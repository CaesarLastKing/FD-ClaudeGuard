//! Claude 使用端（网页端 / 桌面客户端 / CLI）分类：本地进程与实时连接两套入口共用同一口径。
//!
//! 口径约定：Claude 桌面客户端内置的 Claude Code（Code 标签页）虽然运行的是 `claude-code\<ver>\claude.exe`，
//! 但属于桌面客户端的使用，统一计入“客户端”；只有独立安装的 CLI（npm / bun / native / `.local\bin`）
//! 以及 IDE / 终端拉起的 Claude Code 才计入 “CLI”。
//! 熔断判定把 `desktop` 与 `cli` 同等视为 Claude 客户端，本口径只影响时长统计与界面标签。

/// 统一路径分隔符并转小写，便于跨来源（Win32 映像路径 / Mihomo 连接元数据）匹配
fn normalize_path(raw: &str) -> String {
    raw.trim().replace('/', "\\").to_ascii_lowercase()
}

/// 判断路径是否为 Claude 桌面客户端内置的 Claude Code 二进制：
/// - MSIX 版：`%LOCALAPPDATA%\Claude-Data\claude_<pkg>\claude-code\<ver>\...\claude.exe`
/// - MSIX 虚拟化 Roaming：`%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\claude-code\...`
/// - 非 MSIX 版：`%APPDATA%\Claude\claude-code\<ver>\...\claude.exe`
pub(crate) fn is_desktop_embedded_claude_code_path(path: &str) -> bool {
    let norm = normalize_path(path);
    (norm.contains("\\claude-data\\") && norm.contains("\\claude-code\\"))
        || norm.contains("\\appdata\\roaming\\claude\\claude-code\\")
        || norm.contains("\\localcache\\roaming\\claude\\claude-code\\")
}

/// 进程侧与连接侧共用的独立 CLI 路径判据（排除桌面客户端内置 Claude Code 后生效）
fn is_standalone_cli_image_path(norm: &str) -> bool {
    norm.contains("\\.local\\bin\\")
        || norm.contains("\\.claude\\local\\")
        || norm.contains("\\anthropic.claude-code-")
        || norm.contains("\\@anthropic-ai\\claude-code\\")
        || norm.contains("\\claude-code\\")
        || norm.contains("\\npm\\")
        || norm.contains("node_modules")
        || norm.contains("\\.volta\\")
        || norm.contains("\\.fnm\\")
        || norm.contains("\\.nvm\\")
        || norm.contains("\\.bun\\")
}

/// 纯函数：依据进程名与可选映像路径区分本地 Claude 进程属于 `"cli"` 还是 `"desktop"`
pub fn classify_claude_process_surface(exe_name: &str, image_path: Option<&str>) -> &'static str {
    let lower_name = exe_name.trim().to_ascii_lowercase();
    if super::is_cli_script_interpreter_exe(&lower_name)
        || lower_name.contains("claude-code")
        || lower_name.contains("claude-cli")
    {
        return "cli";
    }
    if let Some(raw_path) = image_path {
        if is_desktop_embedded_claude_code_path(raw_path) {
            return "desktop";
        }
        let norm = normalize_path(raw_path);
        if is_standalone_cli_image_path(&norm) {
            return "cli";
        }
    }
    "desktop"
}

pub(crate) fn is_browser_process_name(proc_name: &str) -> bool {
    let lower = proc_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "arc.exe"
            | "vivaldi.exe"
            | "chromium.exe"
            | "zen.exe"
            | "waterfox.exe"
            | "floorp.exe"
            | "thorium.exe"
            | "centbrowser.exe"
            | "360chrome.exe"
            | "360se.exe"
            | "qqbrowser.exe"
            | "yandex.exe"
            | "chrome"
            | "msedge"
            | "firefox"
            | "brave"
            | "opera"
            | "arc"
            | "vivaldi"
            | "chromium"
            | "safari"
    )
}

fn is_cli_or_ide_process_name(proc_name: &str, lower_path: &str) -> bool {
    let lower = proc_name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "node.exe"
            | "node"
            | "bun.exe"
            | "bun"
            | "deno.exe"
            | "deno"
            | "claude-code.exe"
            | "claude-code"
            | "pwsh.exe"
            | "powershell.exe"
            | "wt.exe"
            | "cmd.exe"
            | "code.exe"
            | "cursor.exe"
            | "windsurf.exe"
    ) {
        return true;
    }
    if matches!(lower.as_str(), "claude.exe" | "claude") && !lower_path.is_empty() {
        if is_desktop_embedded_claude_code_path(lower_path) {
            return false;
        }
        return is_standalone_cli_image_path(lower_path) || lower_path.contains("claude-code");
    }
    false
}

/// 判断进程名是否为 Orca 宿主或 sidecar / 终端托管进程
pub fn is_orca_process_name(proc_name: &str) -> bool {
    let lower = proc_name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "orca.exe"
            | "orca"
            | "orca-sidecar.exe"
            | "orca-sidecar"
            | "orca-terminal-host.exe"
            | "orca-terminal-host"
            | "orca-ide.exe"
            | "orca-dev.exe"
    )
}

/// 纯函数：依据进程名、映像路径与父进程名细分 Claude 进程宿主类型：
/// `"orca_cli"`（Orca 托管 CLI）| `"desktop"`（官方桌面端）| `"cli"`（独立 CLI）
pub fn classify_claude_process_host_kind(
    exe_name: &str,
    image_path: Option<&str>,
    parent_exe_name: Option<&str>,
) -> &'static str {
    if let Some(parent) = parent_exe_name {
        if is_orca_process_name(parent)
            && !image_path
                .map(is_desktop_embedded_claude_code_path)
                .unwrap_or(false)
        {
            return "orca_cli";
        }
    }
    classify_claude_process_surface(exe_name, image_path)
}

/// 纯函数：依据本机存活 Claude 进程宿主拆解，判断 `claude.exe` 连接是否可无歧义归属 Orca CLI（防多端并发串标）：
/// - 独立 CLI 路径（`is_cli_path`）：仅当存在 Orca 托管 CLI 且无独立 CLI 并发（`orca_cli > 0 && standalone_cli == 0`）时归为 Orca CLI；
/// - 路径缺失（`path_empty`）：仅当仅存在 Orca 托管 CLI 且无桌面端与独立 CLI 并发（`orca_cli > 0 && desktop == 0 && standalone_cli == 0`）时归为 Orca CLI；
/// - 其他场景（含多端并发或明确桌面端路径）绝不盲目强标为 Orca CLI。
pub fn should_attribute_claude_conn_to_orca(
    bd: ClaudeProcHostBreakdown,
    is_cli_path: bool,
    path_empty: bool,
) -> bool {
    if bd.orca_cli == 0 {
        return false;
    }
    if is_cli_path {
        return bd.standalone_cli == 0;
    }
    if path_empty {
        return bd.desktop == 0 && bd.standalone_cli == 0;
    }
    false
}

/// 区分单条实时连接的来源端：浏览器网页端 / Orca / 桌面客户端 / 独立 CLI / 未识别
pub fn classify_connection_client_surface(
    raw_proc: &str,
    resolved_proc: Option<&str>,
    process_path: &str,
) -> (&'static str, &'static str) {
    classify_connection_client_surface_with_hosts(
        raw_proc,
        resolved_proc,
        process_path,
        ClaudeProcHostBreakdown::default(),
    )
}

/// 支持感知本机 Orca 托管 CLI 态的连接来源分类（兼容布尔入参，等价于仅存在 Orca 托管 CLI）
pub fn classify_connection_client_surface_with_orca(
    raw_proc: &str,
    resolved_proc: Option<&str>,
    process_path: &str,
    orca_hosted_cli_active: bool,
) -> (&'static str, &'static str) {
    let hosts = if orca_hosted_cli_active {
        ClaudeProcHostBreakdown {
            total: 1,
            orca_cli: 1,
            desktop: 0,
            standalone_cli: 0,
        }
    } else {
        ClaudeProcHostBreakdown::default()
    };
    classify_connection_client_surface_with_hosts(raw_proc, resolved_proc, process_path, hosts)
}

/// 高精度多端并发感知连接来源分类：
/// - `Orca.exe` / `orca-sidecar.exe` / `orca-terminal-host.exe` 直接归类为 `("orca", "Orca")`；
/// - `claude.exe` 连接结合 `hosts` 拆解严格防串标，避免 Orca + 独立 CLI 或 Orca + 桌面端并发时误标。
pub fn classify_connection_client_surface_with_hosts(
    raw_proc: &str,
    resolved_proc: Option<&str>,
    process_path: &str,
    hosts: ClaudeProcHostBreakdown,
) -> (&'static str, &'static str) {
    let chosen = if raw_proc.trim().is_empty() {
        resolved_proc.unwrap_or("").trim()
    } else {
        raw_proc.trim()
    };
    let lower_proc = chosen.to_ascii_lowercase();
    let lower_path = normalize_path(process_path);

    if lower_proc.is_empty() {
        return ("unknown", "未识别");
    }
    if is_orca_process_name(&lower_proc) {
        return ("orca", "Orca");
    }
    if is_browser_process_name(&lower_proc) {
        return ("web", "网页端");
    }
    if matches!(lower_proc.as_str(), "codex.exe" | "codex") {
        return ("cli", "Codex CLI");
    }
    if matches!(lower_proc.as_str(), "agy.exe" | "agy") {
        return ("cli", "AGY CLI");
    }
    if matches!(lower_proc.as_str(), "chatgpt.exe" | "chatgpt") {
        return ("desktop", "ChatGPT");
    }
    if matches!(
        lower_proc.as_str(),
        "antigravity.exe"
            | "antigravity"
            | "language_server.exe"
            | "language_server_windows_x64.exe"
    ) {
        return ("desktop", "Antigravity");
    }
    if is_cli_or_ide_process_name(&lower_proc, &lower_path) {
        if matches!(lower_proc.as_str(), "claude.exe" | "claude")
            && should_attribute_claude_conn_to_orca(hosts, true, false)
        {
            return ("orca", "Orca CLI");
        }
        return ("cli", "CLI");
    }
    if lower_proc.contains("claude")
        || lower_proc == "chrome-native-host.exe"
        || lower_proc == "cowork-svc.exe"
        || lower_path.contains("anthropicclaude")
        || lower_path.contains("windowsapps\\claude")
    {
        if matches!(lower_proc.as_str(), "claude.exe" | "claude")
            && should_attribute_claude_conn_to_orca(hosts, false, lower_path.is_empty())
        {
            return ("orca", "Orca CLI");
        }
        return ("desktop", "客户端");
    }
    ("unknown", "未识别")
}

/// 本地存活 Claude 进程的宿主来源细分计数（Orca CLI / 桌面客户端 / 独立 CLI）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClaudeProcHostBreakdown {
    pub total: u32,
    pub orca_cli: u32,
    pub desktop: u32,
    pub standalone_cli: u32,
}

/// 统计当前存活 Claude 进程的宿主拆解（复用短缓存进程快照，3 层祖先追踪识别 Orca 托管 CLI）
pub fn summarize_claude_process_hosts() -> ClaudeProcHostBreakdown {
    let procs = super::list_claude_processes();
    if procs.is_empty() {
        return ClaudeProcHostBreakdown::default();
    }
    #[cfg(windows)]
    let (ppid_map, name_map) = {
        let raw = super::snapshot_all_processes_win32_cached(false);
        let mut p_map = std::collections::HashMap::<u32, u32>::with_capacity(raw.len());
        let mut n_map = std::collections::HashMap::<u32, String>::with_capacity(raw.len());
        for (pid, ppid, name) in raw {
            p_map.insert(pid, ppid);
            n_map.insert(pid, name);
        }
        (p_map, n_map)
    };
    let mut out = ClaudeProcHostBreakdown {
        total: procs.len() as u32,
        ..Default::default()
    };
    for proc_info in procs {
        #[cfg(windows)]
        let (img, parent_name) = {
            let img = super::query_process_image_path_win32(proc_info.pid);
            let mut ancestor = ppid_map.get(&proc_info.pid).copied();
            let mut found_parent: Option<String> = None;
            for _ in 0..3 {
                let Some(cur_pid) = ancestor else { break };
                if let Some(nm) = name_map.get(&cur_pid) {
                    if is_orca_process_name(nm) {
                        found_parent = Some(nm.clone());
                        break;
                    }
                    if found_parent.is_none() {
                        found_parent = Some(nm.clone());
                    }
                }
                ancestor = ppid_map.get(&cur_pid).copied().filter(|&p| p != cur_pid && p != 0);
            }
            (img, found_parent)
        };
        #[cfg(not(windows))]
        let (img, parent_name): (Option<String>, Option<String>) = (None, None);

        match classify_claude_process_host_kind(&proc_info.name, img.as_deref(), parent_name.as_deref()) {
            "orca_cli" => out.orca_cli = out.orca_cli.saturating_add(1),
            "cli" => out.standalone_cli = out.standalone_cli.saturating_add(1),
            _ => out.desktop = out.desktop.saturating_add(1),
        }
    }
    out
}

/// 快速判断当前是否存在由 Orca 托管运行的 Claude CLI 进程（供连接层识别 Orca CLI 流量）
pub fn has_active_orca_hosted_claude_cli() -> bool {
    summarize_claude_process_hosts().orca_cli > 0
}

/// 网页端真实对话活跃域名白名单：仅认 `claude.ai`（排除文档站/官网/Console/OAuth 回调误算）
pub fn is_web_chat_activity_host(raw_host: &str) -> bool {
    let host_no_port = raw_host
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    host_no_port == "claude.ai" || host_no_port.ends_with(".claude.ai")
}

/// 网页端真实流量增长追踪器：
/// 浏览器后台空挂 `claude.ai` Keep-Alive 连接时字节数几乎不变；按连接累计“自上次判活以来的增量”，
/// 达到 512B 阈值后判活并重置累计，兼顾过滤空挂标签页与识别缓慢流式输出（涓流）对话。
#[derive(Debug, Default)]
pub struct WebSurfaceTrafficTracker {
    initialized: bool,
    /// `conn_id -> (last_total_bytes, pending_delta_since_last_active)`
    conn_state: std::collections::HashMap<String, (u64, u64)>,
}

impl WebSurfaceTrafficTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// 观测当前浏览器侧实时连接 `(id, host, total_bytes)`，返回本轮是否存在真实网页端流量活跃。
    /// 注：新建连接阈值设为 8192B（高于单次 Cloudflare TLS 1.3 握手 + 空心跳常见 ~3~6KB 开销），
    /// 避免后台空挂标签页空闲回收重连时触发假活跃；未达 8192B 的新连接先入基线，靠后续增量累计判活。
    pub fn observe<'a>(&mut self, conns: impl IntoIterator<Item = (&'a str, &'a str, u64)>) -> bool {
        const MIN_DELTA_BYTES: u64 = 512;
        const MIN_NEW_CONN_BYTES: u64 = 8192;

        let mut next_map = std::collections::HashMap::new();
        let mut active = false;
        for (id, host, total_bytes) in conns {
            if !is_web_chat_activity_host(host) {
                continue;
            }
            let next_pending = if let Some(&(prev_bytes, prev_pending)) = self.conn_state.get(id) {
                let delta = total_bytes.saturating_sub(prev_bytes);
                let acc = prev_pending.saturating_add(delta);
                if acc >= MIN_DELTA_BYTES {
                    active = true;
                    0
                } else {
                    acc
                }
            } else if self.initialized && total_bytes >= MIN_NEW_CONN_BYTES {
                active = true;
                0
            } else {
                0
            };
            next_map.insert(id.to_string(), (total_bytes, next_pending));
        }
        self.conn_state = next_map;
        self.initialized = true;
        active
    }

    /// 观测可选快照：当上游 `/connections` 瞬态拉取失败（`None`）时保留既有基线不清空，防止恢复首拍老连接集体误判活跃
    pub fn observe_snapshot<'a, I>(&mut self, snapshot: Option<I>) -> bool
    where
        I: IntoIterator<Item = (&'a str, &'a str, u64)>,
    {
        match snapshot {
            Some(conns) => self.observe(conns),
            None => false,
        }
    }
}

/// 进程级单例入口：供雷达循环判断本拍是否存在真实网页端流量活跃
pub fn observe_web_chat_traffic_active<'a>(
    conns: impl IntoIterator<Item = (&'a str, &'a str, u64)>,
) -> bool {
    static TRACKER: std::sync::OnceLock<std::sync::Mutex<WebSurfaceTrafficTracker>> =
        std::sync::OnceLock::new();
    let lock = TRACKER.get_or_init(|| std::sync::Mutex::new(WebSurfaceTrafficTracker::new()));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    guard.observe_snapshot(Some(conns))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSIX_EMBEDDED: &str = r"C:\Users\demo\AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.3\e781a361fa48\claude.exe";
    const MSIX_LOCALCACHE_EMBEDDED: &str = r"C:\Users\demo\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude-code\2.1.3\claude.exe";
    const ROAMING_EMBEDDED: &str = r"C:\Users\demo\AppData\Roaming\Claude\claude-code\2.1.3\claude.exe";

    #[test]
    fn web_traffic_tracker_ignores_idle_tabs_and_non_chat_hosts() {
        assert!(is_web_chat_activity_host("claude.ai"));
        assert!(is_web_chat_activity_host("api.claude.ai:443"));
        assert!(!is_web_chat_activity_host("docs.anthropic.com"));
        assert!(!is_web_chat_activity_host("claude.com"));

        let mut tracker = WebSurfaceTrafficTracker::new();
        // 首轮建立基线：早已挂在后台的空闲连接不立即判活跃
        assert!(!tracker.observe([("c1", "claude.ai", 12000)]));
        // 后续轮次字节数无增长或仅极小 keepalive (<512B)：不计入网页端活跃
        assert!(!tracker.observe([("c1", "claude.ai", 12000)]));
        assert!(!tracker.observe([("c1", "claude.ai", 12100)]));
        // 非 claude.ai 域名即使有流量增长也不计入网页端
        assert!(!tracker.observe([("c2", "docs.anthropic.com", 50000)]));
        // 真实对话产生流量增长 (>=512B) 或新建显著有效连接 (>=8192B)：准确判活跃；
        // 仅 ~4KB 的后台 TLS 握手重连不直接判活，待后续增量达标再判活
        assert!(tracker.observe([("c1", "claude.ai", 16000)]));
        assert!(!tracker.observe([("c_tls_only", "claude.ai", 4096)]));
        assert!(tracker.observe([("c3", "claude.ai", 10240)]));
    }

    #[test]
    fn web_traffic_tracker_preserves_baseline_on_transient_fetch_failure() {
        let mut tracker = WebSurfaceTrafficTracker::new();
        // 建立空闲老连接基线 (25KB)
        assert!(!tracker.observe_snapshot(Some([("c1", "claude.ai", 25_000)])));
        // 瞬态拉取失败 (None) 绝不能清空已有 conn_state 基线
        assert!(!tracker.observe_snapshot::<[(&str, &str, u64); 0]>(None));
        // 下一拍恢复且老连接零增长：必须仍判不活跃（回归防 P1-2）
        assert!(!tracker.observe_snapshot(Some([("c1", "claude.ai", 25_000)])));
        // 真正发生对话增长 (>=512B) 才判活跃
        assert!(tracker.observe_snapshot(Some([("c1", "claude.ai", 25_600)])));
    }

    #[test]
    fn web_traffic_tracker_accumulates_trickle_and_resets_after_active() {
        let mut tracker = WebSurfaceTrafficTracker::new();
        // 首轮建基线
        assert!(!tracker.observe([("c1", "claude.ai", 10_000)]));
        // 连续 3 轮各 +200B：第 1、2 轮累计 200B / 400B 不判活，第 3 轮累计 600B >= 512B 判活并重置
        assert!(!tracker.observe([("c1", "claude.ai", 10_200)]));
        assert!(!tracker.observe([("c1", "claude.ai", 10_400)]));
        assert!(tracker.observe([("c1", "claude.ai", 10_600)]));
        // 判活后已重置累计：下一轮仅 +200B 不应立即再判活，再两轮才再次判活
        assert!(!tracker.observe([("c1", "claude.ai", 10_800)]));
        assert!(!tracker.observe([("c1", "claude.ai", 11_000)]));
        assert!(tracker.observe([("c1", "claude.ai", 11_200)]));
    }

    #[test]
    fn desktop_embedded_claude_code_counts_as_desktop_not_cli() {
        assert!(is_desktop_embedded_claude_code_path(MSIX_EMBEDDED));
        assert!(is_desktop_embedded_claude_code_path(MSIX_LOCALCACHE_EMBEDDED));
        assert!(is_desktop_embedded_claude_code_path(ROAMING_EMBEDDED));
        assert!(is_desktop_embedded_claude_code_path(&MSIX_EMBEDDED.replace('\\', "/")));
        assert_eq!(classify_claude_process_surface("claude.exe", Some(MSIX_EMBEDDED)), "desktop");
        assert_eq!(classify_claude_process_surface("claude.exe", Some(MSIX_LOCALCACHE_EMBEDDED)), "desktop");
        assert_eq!(classify_claude_process_surface("claude.exe", Some(ROAMING_EMBEDDED)), "desktop");
        assert_eq!(classify_connection_client_surface("claude.exe", None, MSIX_EMBEDDED).0, "desktop");
        assert_eq!(classify_connection_client_surface("claude.exe", None, MSIX_LOCALCACHE_EMBEDDED).0, "desktop");
        assert_eq!(classify_connection_client_surface("claude.exe", None, ROAMING_EMBEDDED).0, "desktop");
    }

    #[test]
    fn standalone_cli_and_ide_installs_still_count_as_cli() {
        for path in [
            r"C:\Users\demo\.local\bin\claude.exe",
            r"C:\Users\demo\.claude\local\claude.exe",
            "C:/Users/demo/.claude/local/claude.exe",
            "C:/Users/demo/AppData/Roaming/npm/claude.exe",
            r"C:\Users\demo\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe",
            r"C:\Users\demo\.vscode\extensions\anthropic.claude-code-1.0.24\resources\native-binary\claude.exe",
        ] {
            assert!(!is_desktop_embedded_claude_code_path(path), "{path}");
            assert_eq!(classify_claude_process_surface("claude.exe", Some(path)), "cli", "{path}");
            assert_eq!(classify_connection_client_surface("claude.exe", None, path).0, "cli", "{path}");
        }
        assert_eq!(
            classify_claude_process_surface(
                "claude.exe",
                Some(r"C:\Program Files\WindowsApps\Claude_19.9903.0.0_x64__pzs8sxrjxfjjc\app\claude.exe")
            ),
            "desktop"
        );
        assert_eq!(classify_connection_client_surface("chrome.exe", None, "").0, "web");
        assert_eq!(
            classify_connection_client_surface("codex.exe", None, ""),
            ("cli", "Codex CLI")
        );
        assert_eq!(
            classify_connection_client_surface("Codex.exe", None, ""),
            ("cli", "Codex CLI")
        );
        assert_eq!(
            classify_connection_client_surface("agy.exe", None, ""),
            ("cli", "AGY CLI")
        );
        assert_eq!(
            classify_connection_client_surface("ChatGPT.exe", None, ""),
            ("desktop", "ChatGPT")
        );
        assert_eq!(
            classify_connection_client_surface("Antigravity.exe", None, ""),
            ("desktop", "Antigravity")
        );
    }

    #[test]
    fn orca_terminal_host_and_multi_surface_concurrency_prevent_cross_attribution() {
        assert!(is_orca_process_name("orca-terminal-host.exe"));
        assert!(is_orca_process_name("orca-terminal-host"));
        assert_eq!(
            classify_connection_client_surface("orca-terminal-host.exe", None, ""),
            ("orca", "Orca")
        );

        let cli_path = r"C:\Users\demo\.local\bin\claude.exe";
        let only_orca = ClaudeProcHostBreakdown {
            total: 1,
            orca_cli: 1,
            desktop: 0,
            standalone_cli: 0,
        };
        assert_eq!(
            classify_connection_client_surface_with_hosts("claude.exe", None, cli_path, only_orca),
            ("orca", "Orca CLI")
        );
        assert_eq!(
            classify_connection_client_surface_with_hosts("claude.exe", None, "", only_orca),
            ("orca", "Orca CLI")
        );

        // 负例 1：Orca CLI 与独立 CLI 并发运行 -> CLI 路径不盲目强标 Orca CLI，保持 CLI
        let orca_plus_cli = ClaudeProcHostBreakdown {
            total: 2,
            orca_cli: 1,
            desktop: 0,
            standalone_cli: 1,
        };
        assert!(!should_attribute_claude_conn_to_orca(orca_plus_cli, true, false));
        assert_eq!(
            classify_connection_client_surface_with_hosts("claude.exe", None, cli_path, orca_plus_cli),
            ("cli", "CLI")
        );

        // 负例 2：Orca CLI 与桌面端并发运行且路径为空 -> 不盲目把桌面端空路径连接强标为 Orca CLI
        let orca_plus_desktop = ClaudeProcHostBreakdown {
            total: 2,
            orca_cli: 1,
            desktop: 1,
            standalone_cli: 0,
        };
        assert!(!should_attribute_claude_conn_to_orca(orca_plus_desktop, false, true));
        assert_eq!(
            classify_connection_client_surface_with_hosts("claude.exe", None, "", orca_plus_desktop),
            ("desktop", "客户端")
        );
        // 但明确的 CLI 路径在无独立 CLI 并发时仍可准确归属 Orca CLI
        assert_eq!(
            classify_connection_client_surface_with_hosts("claude.exe", None, cli_path, orca_plus_desktop),
            ("orca", "Orca CLI")
        );
    }

    /// 真机只读：打印本机当前 Claude 进程的来源端识别结果（不断言，人工核对）
    #[test]
    #[ignore]
    fn live_print_local_claude_process_surfaces() {
        let (desktop, cli) = crate::process::detect_local_claude_process_surfaces();
        println!("local surfaces: desktop={desktop} cli={cli}");
    }
}
