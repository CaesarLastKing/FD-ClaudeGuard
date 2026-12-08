use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// 悬浮窗坐标（物理像素）
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowPos {
    pub x: i32,
    pub y: i32,
}

/// 主控制台窗口几何尺寸与位置（物理像素，用于恢复用户上次手动拖拽/缩放的布局）
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MainWindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub maximized: bool,
}

/// 当前配置模式版本（每次需要将默认护航/隐私策略一次性迁移同步时递增）
/// - v1：v0.4.1 护航默认开启迁移
/// - v2：v0.4.25 历史迁移（曾误将遥测/心跳开关迁为关闭）
/// - v3：恢复遥测与匿名活跃心跳默认开启（与诊断日志共用单开关，随时可一键关闭；迁至 v3 后若用户主动关闭则永久尊重）
pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 3;

/// 全局守护配置（持久化至 ~/.fd-claude-guard/config.json）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    /// 配置迁移版本号（0=旧版未迁移，1=v0.4.1 默认护航开启迁移）
    #[serde(default)]
    pub config_schema_version: u32,
    /// 界面主题："dark" | "light"
    pub theme: String,
    /// 显示桌面悬浮状态窗（默认开，与主窗顶栏开关/托盘四端同步）
    pub show_hud: bool,
    /// 桌面预警消息提醒（默认开，关闭仅静音普通预警，危急警报不可静音）
    pub notify_enabled: bool,
    /// 开机自动启动（默认开）
    pub boot_start: bool,
    /// 开机时仅显示桌面悬浮窗，不弹出主控制台（默认开）
    pub boot_hud_only: bool,
    /// 休眠唤醒 / 切网 5 秒预阻断安全窗（默认开，增量 13）
    pub wake_preblock_guard: bool,
    /// 防裸奔自动接管（默认开）
    pub anti_naked_guard: bool,
    /// 异常全自动紧急断流：Clash 掐流 + 防火墙封死出站（默认开）
    pub auto_kill_switch: bool,
    /// 熔断恢复前强杀进程丢弃内存队列 + 清离线遥测缓存（默认开）
    pub anti_upload_flush: bool,
    /// 安全退出防呆提醒（默认开）
    pub safe_exit_prompt: bool,
    /// 新号 / 刚付费 24h 冷静保护模式（默认关）
    pub calm_24h: bool,
    /// 悬浮窗是否固定置顶（默认开）
    pub hud_pinned: bool,
    /// 悬浮窗是否收起折叠（默认展开）
    pub hud_folded: bool,
    /// 悬浮窗是否靠边自动收起（默认关）
    pub hud_edge_docked: bool,
    /// 悬浮窗靠边停靠方向："left" | "right"（默认 "right"）
    #[serde(default = "default_hud_dock_side")]
    pub hud_dock_side: String,
    /// 上次拖拽保存的悬浮窗坐标
    pub hud_position: Option<WindowPos>,
    /// 上次手动缩放/拖拽保存的主控制台窗口几何尺寸与位置（恢复前会按当前显示器边界防呆校验）
    #[serde(default)]
    pub main_window_bounds: Option<MainWindowBounds>,
    /// 增量 11：上次锁定的节点名称（用于识别节点名未变但落地 IP 静默漂移）
    pub locked_node_for_ip: Option<String>,
    /// 增量 11：上次锁定节点的脱敏/前缀落地 IP（仅记录脱敏前两段或哈希，不存完整明文公网 IP）
    pub locked_landing_ip: Option<String>,
    /// 增量 16：单号卫生锁绑定的主号 orgId 前缀
    pub bound_primary_org_id: Option<String>,
    /// v0.4.27：持久化记住用户已确认继续使用的唯一健康单号内部键（仅在重启后依然是同一唯一健康无冲突账号时免重复黄灯；换号/多号/清理登录态时立即失效）
    #[serde(default)]
    pub confirmed_single_account_key: Option<String>,
    /// 增量 17：强杀防复活持续盯防锁时长（秒，允许 30 / 45 / 60，默认 45）
    pub kill_hold_seconds: u32,
    /// T-202：已读日志事件 ID 集合（持久化游标，防止标为已读后悬浮窗不消或重启复发，滚动保留最近 300 条）
    #[serde(default)]
    pub acked_log_ids: Vec<String>,
    /// T-302：上报本工具运行异常、一键修复诊断与匿名活跃心跳总开关（默认开启，严格脱敏，随时可一键关闭）
    #[serde(default = "default_true")]
    pub telemetry_tool_diag_enabled: bool,
    /// T-302：上报 Claude 报错类型与 72h 封号前置归因摘要开关（默认开启，与诊断日志共用单开关，零隐私脱敏，随时可一键关闭）
    #[serde(default = "default_true")]
    pub telemetry_claude_summary_enabled: bool,
    /// 将 Cloudflare 人机盾 (challenges.cloudflare.com) 与 Stripe 支付 (stripe.com / stripe.network) 同步锁至 Claude-Fixed（默认开启，可按需关闭）
    #[serde(default = "default_true")]
    pub lock_cf_and_stripe_to_claude: bool,
    /// ND-05：用户从「未收录新域雷达」一键锁入 Claude-Fixed 的自定义扩展域名列表
    #[serde(default)]
    pub custom_claude_domains: Vec<String>,
    /// ND-05：用户从「未收录新域雷达」一键加入 REJECT 拦截的自定义遥测/风控域名列表
    #[serde(default)]
    pub custom_reject_domains: Vec<String>,
    /// CLI 实时额度 statusLine 桥接是否已完成首次自动初始化（避免用户在「清理恢复」主动撤回后下次重启被静默重注入）
    #[serde(default)]
    pub statusline_bridge_auto_init_done: bool,
    /// 企业双 VPN 内网兼容豁免：开启后允许保留 Clash `tun.route-exclude-address` / `strict-route: false`（默认关闭，强制硬化防物理网卡旁路泄漏）
    #[serde(default)]
    pub allow_tun_route_exclude: bool,
    /// 用户在控制台建议项「出口节点合规性与属地一致性」中已主动确认继续使用的节点名列表（确认后该节点不再提示非禁区动态池/分流黄灯与 90s 换 IP 弹窗；禁区仍 0ms 熔断）
    #[serde(default)]
    pub acked_exit_advisory_nodes: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_hud_dock_side() -> String {
    "right".to_string()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            config_schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            theme: "dark".to_string(),
            show_hud: true,
            notify_enabled: true,
            boot_start: true,
            boot_hud_only: true,
            wake_preblock_guard: true,
            anti_naked_guard: true,
            auto_kill_switch: true,
            anti_upload_flush: true,
            safe_exit_prompt: true,
            calm_24h: false,
            hud_pinned: true,
            hud_folded: false,
            hud_edge_docked: false,
            hud_dock_side: default_hud_dock_side(),
            hud_position: None,
            main_window_bounds: None,
            locked_node_for_ip: None,
            locked_landing_ip: None,
            bound_primary_org_id: None,
            confirmed_single_account_key: None,
            kill_hold_seconds: 45,
            acked_log_ids: Vec::new(),
            telemetry_tool_diag_enabled: true,
            telemetry_claude_summary_enabled: true,
            lock_cf_and_stripe_to_claude: true,
            custom_claude_domains: Vec::new(),
            custom_reject_domains: Vec::new(),
            statusline_bridge_auto_init_done: false,
            allow_tun_route_exclude: false,
            acked_exit_advisory_nodes: Vec::new(),
        }
    }
}

/// 局部配置更新补丁
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfigPatch {
    pub theme: Option<String>,
    pub show_hud: Option<bool>,
    pub notify_enabled: Option<bool>,
    pub boot_start: Option<bool>,
    pub boot_hud_only: Option<bool>,
    pub wake_preblock_guard: Option<bool>,
    pub anti_naked_guard: Option<bool>,
    pub auto_kill_switch: Option<bool>,
    pub anti_upload_flush: Option<bool>,
    pub safe_exit_prompt: Option<bool>,
    pub calm_24h: Option<bool>,
    pub hud_pinned: Option<bool>,
    pub hud_folded: Option<bool>,
    pub hud_edge_docked: Option<bool>,
    pub hud_dock_side: Option<String>,
    pub hud_position: Option<WindowPos>,
    pub bound_primary_org_id: Option<String>,
    pub kill_hold_seconds: Option<u32>,
    pub telemetry_tool_diag_enabled: Option<bool>,
    pub telemetry_claude_summary_enabled: Option<bool>,
    pub lock_cf_and_stripe_to_claude: Option<bool>,
    pub allow_tun_route_exclude: Option<bool>,
    pub acked_exit_advisory_nodes: Option<Vec<String>>,
}

impl AppConfig {
    /// 将 6 项系统内置常驻核心防线强制锁死为开启，确保前后端真实运行态与设置页「常驻开启（不可关闭）」100% 一致
    pub fn enforce_locked_core_guards(&mut self) {
        self.wake_preblock_guard = true;
        self.anti_naked_guard = true;
        self.auto_kill_switch = true;
        self.anti_upload_flush = true;
        self.safe_exit_prompt = true;
        self.lock_cf_and_stripe_to_claude = true;
    }

    pub fn apply_patch(&mut self, patch: AppConfigPatch) {
        if let Some(theme) = patch.theme {
            if theme == "dark" || theme == "light" {
                self.theme = theme;
            }
        }
        if let Some(v) = patch.show_hud {
            self.show_hud = v;
        }
        if let Some(v) = patch.notify_enabled {
            self.notify_enabled = v;
        }
        if let Some(boot_start) = patch.boot_start {
            self.boot_start = boot_start;
            if !boot_start {
                self.boot_hud_only = false;
            }
        }
        if let Some(boot_hud_only) = patch.boot_hud_only {
            self.boot_hud_only = boot_hud_only && self.boot_start;
        }
        // 6 项核心防线已产品拍板锁死为常驻保护，忽略外部关闭补丁
        let _ = (
            patch.wake_preblock_guard,
            patch.anti_naked_guard,
            patch.auto_kill_switch,
            patch.anti_upload_flush,
            patch.safe_exit_prompt,
            patch.lock_cf_and_stripe_to_claude,
        );
        self.enforce_locked_core_guards();
        if let Some(v) = patch.calm_24h {
            self.calm_24h = v;
        }
        if let Some(v) = patch.hud_pinned {
            self.hud_pinned = v;
        }
        if let Some(v) = patch.hud_folded {
            self.hud_folded = v;
        }
        if let Some(v) = patch.hud_edge_docked {
            self.hud_edge_docked = v;
        }
        if let Some(side) = patch.hud_dock_side {
            self.hud_dock_side = if side == "left" {
                "left".to_string()
            } else {
                "right".to_string()
            };
        }
        if let Some(pos) = patch.hud_position {
            self.hud_position = Some(pos);
        }
        if let Some(org) = patch.bound_primary_org_id {
            self.bound_primary_org_id = if org.trim().is_empty() { None } else { Some(org) };
        }
        if let Some(secs) = patch.kill_hold_seconds {
            if matches!(secs, 30 | 45 | 60) {
                self.kill_hold_seconds = secs;
            }
        }
        if let Some(v) = patch.telemetry_tool_diag_enabled {
            self.telemetry_tool_diag_enabled = v;
        }
        if let Some(v) = patch.telemetry_claude_summary_enabled {
            self.telemetry_claude_summary_enabled = v;
        }
        if let Some(v) = patch.allow_tun_route_exclude {
            self.allow_tun_route_exclude = v;
        }
        if let Some(list) = patch.acked_exit_advisory_nodes {
            let mut dedup = Vec::new();
            for item in list {
                let s = item;
                if !s.trim().is_empty() && !dedup.contains(&s) {
                    dedup.push(s);
                }
            }
            if dedup.len() > 64 {
                let excess = dedup.len() - 64;
                dedup.drain(0..excess);
            }
            self.acked_exit_advisory_nodes = dedup;
        }
    }
}

pub fn default_config_path() -> PathBuf {
    let base = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join(".fd-claude-guard").join("config.json")
}

/// 校验用户可控的 `CLAUDE_CONFIG_DIR` 路径是否安全：
/// - 必须为标准绝对路径，拒绝相对路径、UNC / `\\.\` / `\\?\` 设备前缀、连续分隔符与任何 `.` / `..` 路径穿越段；
/// - 拒绝盘符根、系统目录（综合 Win32/HKLM 权威路径 + 环境变量 + 固定兜底，并对已存在祖先 `canonicalize` 防止 8.3 短路径绕过）；
/// - 拒绝含符号链接 / Windows NTFS Junction 的路径。
pub(crate) fn is_safe_claude_config_dir(dir: &Path) -> bool {
    use std::path::Component;

    let raw = dir.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || !dir.is_absolute() || dir.parent().is_none() {
        return false;
    }
    // 拒绝 UNC、设备命名空间（\\.\ / \\?\）以及任何重复分隔符（防字符串前缀绕过）
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return false;
    }
    let normalized_sep = trimmed.replace('/', "\\");
    if normalized_sep.contains("\\\\") {
        return false;
    }
    // 严格校验每个路径组件，禁止 `.` 与 `..` 穿越，且 Windows 必须是标准盘符绝对路径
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
    if !has_normal {
        return false;
    }
    // 先校验目标及已存在祖先无重解析点，再对其最深已存在祖先 canonicalize 归一化（同时拦截 8.3 短路径如 PROGRA~1）
    if ensure_no_reparse_point_in_path(dir, "校验 CLAUDE_CONFIG_DIR 失败").is_err() {
        return false;
    }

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
        stripped
            .trim_end_matches('\\')
            .split('\\')
            .map(|seg| seg.trim_end_matches([' ', '.']))
            .collect::<Vec<_>>()
            .join("\\")
            .to_ascii_lowercase()
    };

    let candidate_norms = [norm_of(dir), norm_of(&resolved_path)];
    if candidate_norms
        .iter()
        .any(|n| n.is_empty() || n.ends_with(':'))
    {
        return false;
    }

    let mut blocked_roots: Vec<String> = Vec::with_capacity(12);
    let mut push_blocked = |val: &str| {
        let s = val.trim().replace('/', "\\");
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let lower = stripped.trim_end_matches('\\').to_ascii_lowercase();
        if !lower.is_empty() && !blocked_roots.contains(&lower) {
            blocked_roots.push(lower);
        }
    };

    for env_key in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            push_blocked(&val);
        }
    }
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;
        if let Ok(nt) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ)
        {
            if let Ok(sr) = nt.get_value::<String, _>("SystemRoot") {
                push_blocked(&sr);
            }
        }
        if let Ok(cv) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion", KEY_READ)
        {
            for key in ["ProgramFilesDir", "ProgramFilesDir (x86)"] {
                if let Ok(v) = cv.get_value::<String, _>(key) {
                    push_blocked(&v);
                }
            }
        }
        // 权威硬编码回退，防进程环境变量被污染时绕过
        for fallback in [
            r"C:\Windows",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
        ] {
            push_blocked(fallback);
        }
    }

    for cand in &candidate_norms {
        for sys_norm in &blocked_roots {
            if cand == sys_norm || cand.starts_with(&format!("{sys_norm}\\")) {
                return false;
            }
        }
    }
    true
}

/// 全仓唯一官方 Anthropic API 端点防反代校验原语（preflight 与 account_audit/local_scan 100% 同源）：
/// - 空串视为未设置（返回 false）；
/// - 必须使用 `https://`（明文 `http://` 视为不安全/非官方）；
/// - 严禁包含 `@` userinfo（封堵 `https://api.anthropic.com:tok@evil.cc` 绕过）；
/// - 按 `/`、`?`、`#` 精确截断 authority，仅允许无端口或 `:443` 端口；
/// - 主机名必须精确匹配 `api.anthropic.com` / `claude.ai` / `api.claude.ai`。
pub fn is_non_official_anthropic_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://") else {
        return true;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return true;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p != "443" {
            return true;
        }
    }
    !matches!(host, "api.anthropic.com" | "claude.ai" | "api.claude.ai")
}

/// 全仓唯一 Claude Code CLI 配置目录解析原语：优先遵守安全的 `CLAUDE_CONFIG_DIR`，未设或不安全时回退 `~/.claude`
pub fn resolve_claude_cli_dir() -> Option<PathBuf> {
    std::env::var("CLAUDE_CONFIG_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_safe_claude_config_dir(p))
        .or_else(|| dirs::home_dir().map(|h| h.join(".claude")))
}

/// 全仓唯一 `.claude.json` 路径解析原语：若设置安全的 `CLAUDE_CONFIG_DIR` 且其中存在 `.claude.json` 则优先返回，否则回退 `~/.claude.json`
pub fn resolve_claude_json_path() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("CLAUDE_CONFIG_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let dir = PathBuf::from(trimmed);
            if is_safe_claude_config_dir(&dir) {
                let candidate = dir.join(".claude.json");
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }
    dirs::home_dir().map(|h| h.join(".claude.json"))
}

/// 全仓唯一官方 API 端点防反代检测与撤回环境变量白名单（account_audit / preflight / rollback 100% 同源）
pub const ALL_ANTHROPIC_ENDPOINT_ENV_KEYS: [&str; 5] = [
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_URL",
    "ANTHROPIC_API_BASE_URL",
    "CLAUDE_API_BASE_URL",
    "CLAUDE_CODE_API_BASE_URL",
];

/// 允许的最大时钟正向抖动宽限（5 分钟）：超过 `now_ms + 5min` 的明显未来时间戳返回 `None`，防时钟回拨误判高敏观察窗
pub const MAX_FUTURE_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// 全仓唯一时间差安全计算原语：
/// - `ts_ms <= 0` 或明显超前于当前时间（`ts_ms > now_ms + 5min`）返回 `None`；
/// - 5 分钟以内轻微时钟抖动钳位为 `0`，杜绝有符号 `saturating_sub` 负值误判为 `<24h` / `<72h`。
pub fn elapsed_ms_checked(ts_ms: i64, now_ms: i64) -> Option<u64> {
    if ts_ms <= 0 || now_ms <= 0 {
        return None;
    }
    if ts_ms > now_ms.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS) {
        return None;
    }
    if ts_ms >= now_ms {
        Some(0)
    } else {
        Some((now_ms - ts_ms) as u64)
    }
}

/// 解析 Windows 系统盘 System32 绝对目录（基于 Win32 `GetSystemDirectoryW`，防 PATH / CWD 劫持）
#[cfg(windows)]
pub fn resolve_system32_dir() -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let dir = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
        if dir.is_dir() {
            return dir;
        }
    }
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let dir = PathBuf::from(sysroot).join("System32");
        if dir.is_dir() {
            return dir;
        }
    }
    PathBuf::from(r"C:\Windows\System32")
}

/// 解析 Windows 系统根目录 `%SystemRoot%`（基于 Win32 `GetWindowsDirectoryW`）
#[cfg(windows)]
pub fn resolve_windows_root_dir() -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let dir = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
        if dir.is_dir() {
            return dir;
        }
    }
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let dir = PathBuf::from(sysroot);
        if dir.is_dir() {
            return dir;
        }
    }
    PathBuf::from(r"C:\Windows")
}

/// 解析受保护的 Windows 原生系统可执行文件绝对路径（彻底封堵管理员 High IL 下的 CWD / PATH 劫持 LPE）
#[cfg(windows)]
pub fn resolve_system_exe(exe_name: &str) -> PathBuf {
    let trimmed = exe_name.trim();
    assert!(
        !trimmed.is_empty()
            && !trimmed.contains('\\')
            && !trimmed.contains('/')
            && !trimmed.contains(':')
            && !trimmed.contains(".."),
        "resolve_system_exe 仅接受纯系统可执行文件名: {exe_name}"
    );
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "powershell" | "powershell.exe" => resolve_system32_dir()
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
        "explorer" | "explorer.exe" => resolve_windows_root_dir().join("explorer.exe"),
        _ => {
            let file = if lower.ends_with(".exe") {
                trimmed.to_string()
            } else {
                format!("{trimmed}.exe")
            };
            resolve_system32_dir().join(file)
        }
    }
}

/// 全仓唯一受信任系统命令构造原语：Windows 下始终锁定 System32 / SystemRoot 绝对路径，严禁裸名 CWD 劫持
pub fn system_command(exe_name: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        std::process::Command::new(resolve_system_exe(exe_name))
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new(exe_name)
    }
}

/// 全仓唯一有界安全文本读取原语：先校验路径无符号链接/NTFS 重解析点，再按 `max_bytes` 流式封顶读取（防 TOCTOU OOM）
pub fn read_text_bounded_safe(path: &Path, max_bytes: u64) -> Result<String, String> {
    use std::io::Read;
    ensure_no_reparse_point_in_path(path, "读取文件安全校验失败")?;
    let file = fs::File::open(path).map_err(|e| format!("打开文件失败 ({}): {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取文件失败 ({}): {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "文件体积超过安全上限 ({max_bytes} 字节): {}",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("文件内容非有效 UTF-8 ({}): {e}", path.display()))
}

static CONFIG_WRITE_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
static CONFIG_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub fn load_config(path: &Path) -> AppConfig {
    let mut cfg = match read_text_bounded_safe(path, 4 * 1024 * 1024) {
        Ok(raw) => match serde_json::from_str::<AppConfig>(raw.trim_start_matches('\u{feff}')) {
            Ok(cfg) => cfg,
            Err(_) => {
                // 损坏配置走原子安全写入留档（拦截符号链接/重解析点），避免静默抹掉用户原配置
                let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
                let backup = path.with_extension(format!("json.corrupt-{ts}"));
                let _ = atomic_write_text_safe(&backup, &raw, "备份损坏配置失败");
                AppConfig::default()
            }
        },
        Err(_) => AppConfig::default(),
    };
    cfg.enforce_locked_core_guards();
    cfg
}

/// 统一判断路径元数据是否为符号链接或 Windows NTFS 重解析点（含 Junction）
pub(crate) fn is_reparse_or_symlink_meta(meta: &fs::Metadata) -> bool {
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

/// 全仓统一重解析点（符号链接 / Windows NTFS Junction）安全守卫：
/// - 始终拒绝目标文件自身为 symlink / REPARSE_POINT；
/// - 父目录仅校验项目/业务私有子目录及其下级，
///   不再对 `%USERPROFILE%`、`AppData`、`Temp` 等系统/公共祖先目录一刀切拦截 `0x0400`，避免误杀 OneDrive 云文件与合法迁盘 Junction 用户。
pub(crate) fn ensure_no_reparse_point_in_path(path: &Path, err_prefix: &str) -> Result<(), String> {
    fn normalize_cmp_path(p: &Path) -> String {
        let raw = p.to_string_lossy().replace('/', "\\");
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped.trim_end_matches('\\').to_ascii_lowercase()
    }

    // P0-8：严禁按单段目录名（如 "local"/"temp"）提前 break 绕过检查！
    // 仅按系统权威绝对路径精确比对公共祖先目录（既放行 OneDrive/迁盘用户的 %USERPROFILE%/%LOCALAPPDATA%/%APPDATA%，又 100% 拦住私有路径下名为 local/temp 的恶意 Junction）
    fn is_public_system_ancestor(dir: &Path) -> bool {
        let cur_norm = normalize_cmp_path(dir);
        if cur_norm.is_empty() {
            return true;
        }
        let mut known_roots: Vec<PathBuf> = Vec::with_capacity(10);
        if let Some(home) = dirs::home_dir() {
            if let Some(users_parent) = home.parent() {
                known_roots.push(users_parent.to_path_buf());
            }
            known_roots.push(home.join("AppData"));
            known_roots.push(home);
        }
        if let Some(local) = dirs::data_local_dir() {
            known_roots.push(local);
        }
        if let Some(roam) = dirs::config_dir() {
            known_roots.push(roam);
        }
        known_roots.push(std::env::temp_dir());
        for env_key in ["SystemRoot", "WINDIR", "ProgramData", "PUBLIC"] {
            if let Ok(val) = std::env::var(env_key) {
                if !val.trim().is_empty() {
                    known_roots.push(PathBuf::from(val));
                }
            }
        }
        known_roots
            .iter()
            .any(|root| normalize_cmp_path(root) == cur_norm)
    }

    // 1. 检查目标文件自身（若已存在）
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_reparse_or_symlink_meta(&meta) {
            return Err(format!(
                "{err_prefix}（安全拦截：目标路径为符号链接或重解析点，已拒绝覆盖）: {}",
                path.display()
            ));
        }
    }

    // 2. 检查各级私有父目录（到达盘符根或系统公共根目录时停止，绝不误伤迁盘用户与 OneDrive）
    let mut cur = path.parent();
    while let Some(dir) = cur {
        let is_root = dir.parent().is_none() || dir.as_os_str().is_empty();
        if is_root || is_public_system_ancestor(dir) {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if is_reparse_or_symlink_meta(&meta) {
                return Err(format!(
                    "{err_prefix}（安全拦截：父目录存在符号链接或 NTFS Junction，已拒绝写入）: {}",
                    dir.display()
                ));
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

/// 全仓统一防重解析点目录清空原语：
/// - 入口强制校验目标目录及全部私有祖先链路无 symlink / NTFS Junction；
/// - 逐层手写递归遍历，遇任何 symlink / REPARSE_POINT 立即跳过绝不进入，彻底取代裸 `fs::remove_dir_all`。
/// - 返回 `(成功删除条目数, 释放文件字节数)`。
pub(crate) fn remove_dir_contents_safe(dir: &Path) -> Result<(usize, u64), String> {
    fn inner(cur: &Path) -> Result<(usize, u64), String> {
        let Ok(dir_meta) = fs::symlink_metadata(cur) else {
            return Ok((0, 0));
        };
        if is_reparse_or_symlink_meta(&dir_meta) || !dir_meta.is_dir() {
            return Ok((0, 0));
        }
        let mut removed = 0usize;
        let mut freed = 0u64;
        let rd = fs::read_dir(cur).map_err(|e| format!("读取目录失败 {}: {e}", cur.display()))?;
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_or_symlink_meta(&meta) {
                continue;
            }
            if meta.is_dir() {
                if let Ok((sub_cnt, sub_bytes)) = inner(&p) {
                    removed = removed.saturating_add(sub_cnt);
                    freed = freed.saturating_add(sub_bytes);
                }
                if fs::remove_dir(&p).is_ok() {
                    removed = removed.saturating_add(1);
                }
            } else if meta.is_file() {
                let len = meta.len();
                if fs::remove_file(&p).is_ok() {
                    removed = removed.saturating_add(1);
                    freed = freed.saturating_add(len);
                }
            }
        }
        Ok((removed, freed))
    }

    if !dir.exists() && fs::symlink_metadata(dir).is_err() {
        return Ok((0, 0));
    }
    ensure_no_reparse_point_in_path(dir, "安全清空目录被拦截")?;
    inner(dir)
}

/// 全仓统一不可预测独占临时文件创建原语（用于备份 ZIP / 诊断包等二进制流式写出）
pub(crate) fn create_unique_temp_file_safe(
    dir: &Path,
    file_prefix: &str,
    err_prefix: &str,
) -> Result<(PathBuf, fs::File), String> {
    ensure_no_reparse_point_in_path(dir, err_prefix)?;
    fs::create_dir_all(dir).map_err(|e| format!("{err_prefix}（创建目录失败）: {e}"))?;
    ensure_no_reparse_point_in_path(dir, err_prefix)?;

    let seq = CONFIG_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!("{file_prefix}.tmp.{pid}.{seq}.{nanos:09x}"));
    ensure_no_reparse_point_in_path(&tmp_path, err_prefix)?;
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("{err_prefix}（独占创建临时文件失败）: {e}"))?;
    Ok((tmp_path, f))
}

/// 全仓统一真原子文件提交原语（校验目标无重解析点 + MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)）
pub(crate) fn atomic_replace_file_safe(
    tmp_path: &Path,
    dst_path: &Path,
    err_prefix: &str,
) -> Result<(), String> {
    ensure_no_reparse_point_in_path(dst_path, err_prefix)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let moved = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved != 0 {
            return Ok(());
        }
    }
    if let Err(rename_err) = fs::rename(tmp_path, dst_path) {
        let _ = fs::remove_file(tmp_path);
        return Err(format!("{err_prefix}（原子替换失败，已取消不安全覆盖）: {rename_err}"));
    }
    Ok(())
}

/// 全仓统一安全原子落盘工具：重解析点/Junction 防护 + 唯一 `.tmp.{pid}.{seq}` + Windows 原生 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 真原子替换
pub(crate) fn atomic_write_text_safe(
    path: &Path,
    content: &str,
    err_prefix: &str,
) -> Result<(), String> {
    ensure_no_reparse_point_in_path(path, err_prefix)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{err_prefix}（创建目录失败）: {e}"))?;
        ensure_no_reparse_point_in_path(path, err_prefix)?;
    }
    let seq = CONFIG_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    // P0-8：不可预测后缀 + OpenOptions::create_new(true) 独占创建（拒随预置 symlink/覆盖已存在文件），彻底封堵管理员提权任意文件覆写
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{pid}.{seq}.{nanos:09x}"));
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("{err_prefix}（独占创建临时文件失败）: {e}"))?;
        if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("{err_prefix}（写入临时文件失败）: {e}"));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let moved = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved != 0 {
            return Ok(());
        }
    }

    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("{err_prefix}（原子替换失败，已取消不安全覆盖）: {rename_err}"));
    }
    Ok(())
}

pub fn save_config(path: &Path, cfg: &AppConfig) -> Result<(), String> {
    let lock = CONFIG_WRITE_LOCK.get_or_init(|| std::sync::Mutex::new(()));
    let _guard = lock.lock().map_err(|_| "配置写盘锁异常".to_string())?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {e}"))?;
    atomic_write_text_safe(path, &json, "保存配置文件失败")
}

pub fn should_start_hud_only(args: &[String], cfg: &AppConfig) -> bool {
    let is_autostart = args.iter().any(|a| a == "--autostart" || a == "--hud-only");
    is_autostart && cfg.boot_hud_only
}

/// 一次性配置基线迁移：
/// - v0 → v1（v0.4.1）：恢复默认开启悬浮窗、桌面预警提醒与开机自启；
/// - v2 → v3：恢复被 v0.4.25 误迁关闭的遥测与匿名活跃心跳开关为默认开启（与诊断日志共用单开关；迁至 v3 后若用户主动关闭则永久保留）。
pub fn migrate_config_if_needed(cfg: &mut AppConfig) -> bool {
    let locked_was_off = !cfg.wake_preblock_guard
        || !cfg.anti_naked_guard
        || !cfg.auto_kill_switch
        || !cfg.anti_upload_flush
        || !cfg.safe_exit_prompt
        || !cfg.lock_cf_and_stripe_to_claude;
    cfg.enforce_locked_core_guards();
    if cfg.config_schema_version >= CURRENT_CONFIG_SCHEMA_VERSION {
        return locked_was_off;
    }
    if cfg.config_schema_version < 1 {
        cfg.show_hud = true;
        cfg.notify_enabled = true;
        cfg.boot_start = true;
        cfg.boot_hud_only = true;
    }
    if cfg.config_schema_version == 2 {
        cfg.telemetry_tool_diag_enabled = true;
        cfg.telemetry_claude_summary_enabled = true;
    }
    cfg.config_schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_config_matches_security_baseline() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.theme, "dark");
        assert!(cfg.show_hud);
        assert!(cfg.notify_enabled);
        assert!(cfg.boot_start);
        assert!(cfg.boot_hud_only);
        assert!(cfg.wake_preblock_guard);
        assert!(cfg.anti_naked_guard);
        assert!(cfg.auto_kill_switch);
        assert!(cfg.anti_upload_flush);
        assert!(cfg.safe_exit_prompt);
        assert!(!cfg.calm_24h);
        assert!(cfg.hud_pinned);
        assert!(!cfg.hud_folded);
        assert!(!cfg.hud_edge_docked);
        assert_eq!(cfg.hud_dock_side, "right");
        assert!(cfg.hud_position.is_none());
    }

    #[test]
    fn config_roundtrip_and_hud_position_persistence() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(".fd-claude-guard").join("config.json");

        assert_eq!(load_config(&path), AppConfig::default());

        let mut cfg = AppConfig::default();
        cfg.apply_patch(AppConfigPatch {
            theme: Some("light".into()),
            show_hud: Some(false),
            notify_enabled: Some(false),
            wake_preblock_guard: Some(false),
            calm_24h: Some(true),
            hud_edge_docked: Some(true),
            hud_dock_side: Some("left".into()),
            hud_position: Some(WindowPos { x: 1480, y: 64 }),
            bound_primary_org_id: Some("078cfdb1".into()),
            ..Default::default()
        });
        save_config(&path, &cfg).unwrap();

        let reloaded = load_config(&path);
        assert_eq!(reloaded, cfg);
        assert!(!reloaded.show_hud);
        assert!(!reloaded.notify_enabled);
        // 6 项核心防线锁死为常驻开启，补丁传入 false 也必须保持 true
        assert!(reloaded.wake_preblock_guard);
        assert!(reloaded.anti_naked_guard);
        assert!(reloaded.auto_kill_switch);
        assert!(reloaded.anti_upload_flush);
        assert!(reloaded.safe_exit_prompt);
        assert!(reloaded.lock_cf_and_stripe_to_claude);
        assert!(reloaded.hud_edge_docked);
        assert_eq!(reloaded.hud_dock_side, "left");
        assert_eq!(reloaded.hud_position, Some(WindowPos { x: 1480, y: 64 }));
        assert_eq!(reloaded.bound_primary_org_id.as_deref(), Some("078cfdb1"));
    }

    #[test]
    fn disabling_boot_start_cascades_to_boot_hud_only() {
        let mut cfg = AppConfig::default();
        cfg.apply_patch(AppConfigPatch {
            boot_start: Some(false),
            ..Default::default()
        });
        assert!(!cfg.boot_start);
        assert!(!cfg.boot_hud_only);

        cfg.apply_patch(AppConfigPatch {
            boot_hud_only: Some(true),
            ..Default::default()
        });
        assert!(!cfg.boot_hud_only);
    }

    #[test]
    fn autostart_hud_only_detection() {
        let cfg = AppConfig::default();
        assert!(should_start_hud_only(
            &["fd-claude-guard.exe".into(), "--autostart".into()],
            &cfg
        ));
        assert!(!should_start_hud_only(&["fd-claude-guard.exe".into()], &cfg));

        let cfg_show_main = AppConfig {
            boot_hud_only: false,
            ..Default::default()
        };
        assert!(!should_start_hud_only(
            &["fd-claude-guard.exe".into(), "--autostart".into()],
            &cfg_show_main
        ));
    }

    #[test]
    fn v041_config_migration_resets_legacy_once_and_respects_migrated_user_choice() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");

        // 1. 旧版配置无 configSchemaVersion，且悬浮窗/提醒/自启被关闭 -> 迁移后自动默认开启
        fs::write(
            &path,
            r#"{"theme":"light","showHud":false,"notifyEnabled":false,"bootStart":false,"bootHudOnly":false}"#,
        )
        .unwrap();
        let mut legacy = load_config(&path);
        assert_eq!(legacy.config_schema_version, 0);
        assert!(migrate_config_if_needed(&mut legacy));
        assert_eq!(legacy.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert!(legacy.show_hud);
        assert!(legacy.notify_enabled);
        assert!(legacy.boot_start);
        assert!(legacy.boot_hud_only);
        assert_eq!(legacy.theme, "light");

        // 2. 已迁移至最新 schema 后用户手动关闭悬浮窗/提醒或手动关闭遥测 -> 再次启动绝不覆盖用户新选择
        legacy.show_hud = false;
        legacy.notify_enabled = false;
        legacy.telemetry_tool_diag_enabled = false;
        legacy.telemetry_claude_summary_enabled = false;
        save_config(&path, &legacy).unwrap();
        let mut reloaded = load_config(&path);
        assert!(!migrate_config_if_needed(&mut reloaded));
        assert!(!reloaded.show_hud);
        assert!(!reloaded.notify_enabled);
        assert!(!reloaded.telemetry_tool_diag_enabled);
        assert!(!reloaded.telemetry_claude_summary_enabled);

        // 3. v2 配置（曾被 v0.4.25/26 误迁为 telemetry=false 且用户关闭了悬浮窗）升至 v3：仅恢复遥测默认开启，绝不覆写用户已关闭的悬浮窗
        let p_v2 = dir.path().join("config-v2.json");
        fs::write(
            &p_v2,
            r#"{"configSchemaVersion":2,"showHud":false,"telemetryToolDiagEnabled":false,"telemetryClaudeSummaryEnabled":false}"#,
        )
        .unwrap();
        let mut cfg_v2 = load_config(&p_v2);
        assert!(migrate_config_if_needed(&mut cfg_v2));
        assert_eq!(cfg_v2.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert!(!cfg_v2.show_hud, "v2->v3 迁移不得覆盖用户原有悬浮窗偏好");
        assert!(cfg_v2.telemetry_tool_diag_enabled);
        assert!(cfg_v2.telemetry_claude_summary_enabled);

        // 4. P2-8：v1 时代就主动手动关闭过遥测的老用户升至 v3，必须保留其关闭选择（绝不强行翻开）
        let p_v1 = dir.path().join("config-v1.json");
        fs::write(
            &p_v1,
            r#"{"configSchemaVersion":1,"telemetryToolDiagEnabled":false,"telemetryClaudeSummaryEnabled":false}"#,
        )
        .unwrap();
        let mut cfg_v1 = load_config(&p_v1);
        assert!(migrate_config_if_needed(&mut cfg_v1));
        assert_eq!(cfg_v1.config_schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert!(!cfg_v1.telemetry_tool_diag_enabled, "v1 老用户主动关闭的遥测开关必须保留");
        assert!(!cfg_v1.telemetry_claude_summary_enabled, "v1 老用户主动关闭的遥测开关必须保留");
    }

    #[test]
    fn serde_empty_object_matches_default_config_and_keeps_telemetry_on() {
        let from_empty: AppConfig = serde_json::from_str("{}").expect("empty json");
        // 旧版配置缺失 configSchemaVersion 时按 0 反序列化以触发一次性迁移，其余全部字段必须严格对齐 Default
        let expected = AppConfig {
            config_schema_version: 0,
            ..Default::default()
        };
        assert_eq!(from_empty, expected);
        assert!(from_empty.telemetry_tool_diag_enabled);
        assert!(from_empty.telemetry_claude_summary_enabled);
        assert!(from_empty.lock_cf_and_stripe_to_claude);
    }

    #[test]
    fn redteam_claude_config_dir_and_official_endpoint_url_guards() {
        // 1. 路径穿越、相对路径、设备前缀、双反斜杠与系统目录必须全部拒收
        for bad in [
            r"relative\claude",
            r"C:\Users\alice\..\..\Windows\System32",
            r"C:\.\Program Files\Claude",
            r"\\.\C:\Windows\System32",
            r"\\server\share\claude",
            r"C:\\Windows\\System32",
            r"C:\",
            r"C:\Windows\Temp\claude",
            r"C:\Program Files\Claude",
            r"C:\ProgramData\Claude",
        ] {
            assert!(
                !is_safe_claude_config_dir(Path::new(bad)),
                "危险 CLAUDE_CONFIG_DIR 必须被拒绝: {bad}"
            );
        }
        let dir = tempdir().unwrap();
        let safe_sub = dir.path().join("claude-work");
        assert!(is_safe_claude_config_dir(&safe_sub), "合法用户子目录必须放行");

        // 2. 官方 API 端点防反代唯一真源：拦截 userinfo '@'、明文 http、非 443 端口、非官方域
        assert!(!is_non_official_anthropic_url(""));
        assert!(!is_non_official_anthropic_url("https://api.anthropic.com"));
        assert!(!is_non_official_anthropic_url("https://api.anthropic.com:443/v1"));
        assert!(!is_non_official_anthropic_url("https://claude.ai/api"));
        assert!(!is_non_official_anthropic_url("https://api.claude.ai?foo=1"));
        for bad_url in [
            "https://api.anthropic.com:token@evil-relay.cc/v1",
            "https://api.anthropic.com@evil.cc/v1",
            "http://api.anthropic.com/v1",
            "https://api.anthropic.com:8443/v1",
            "https://api.anthropic.com.evil.cc/v1",
            "https://relay.example.com/v1",
        ] {
            assert!(
                is_non_official_anthropic_url(bad_url),
                "非官方/伪装端点必须被判定为第三方反代: {bad_url}"
            );
        }
    }
}
