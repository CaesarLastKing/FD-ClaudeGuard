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

/// 区分单条实时连接的来源端：浏览器网页端 / 桌面客户端 / CLI 终端 / 未识别
pub fn classify_connection_client_surface(
    raw_proc: &str,
    resolved_proc: Option<&str>,
    process_path: &str,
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
    if is_browser_process_name(&lower_proc) {
        return ("web", "网页端");
    }
    if is_cli_or_ide_process_name(&lower_proc, &lower_path) {
        return ("cli", "CLI");
    }
    if lower_proc.contains("claude")
        || lower_proc == "chrome-native-host.exe"
        || lower_proc == "cowork-svc.exe"
        || lower_path.contains("anthropicclaude")
        || lower_path.contains("windowsapps\\claude")
    {
        return ("desktop", "客户端");
    }
    ("unknown", "未识别")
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
    }

    /// 真机只读：打印本机当前 Claude 进程的来源端识别结果（不断言，人工核对）
    #[test]
    #[ignore]
    fn live_print_local_claude_process_surfaces() {
        let (desktop, cli) = crate::process::detect_local_claude_process_surfaces();
        println!("local surfaces: desktop={desktop} cli={cli}");
    }
}
