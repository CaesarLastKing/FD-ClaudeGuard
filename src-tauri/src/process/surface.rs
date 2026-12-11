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

#[cfg(test)]
mod tests {
    use super::*;

    const MSIX_EMBEDDED: &str = r"C:\Users\demo\AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.3\e781a361fa48\claude.exe";
    const MSIX_LOCALCACHE_EMBEDDED: &str = r"C:\Users\demo\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude-code\2.1.3\claude.exe";
    const ROAMING_EMBEDDED: &str = r"C:\Users\demo\AppData\Roaming\Claude\claude-code\2.1.3\claude.exe";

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
