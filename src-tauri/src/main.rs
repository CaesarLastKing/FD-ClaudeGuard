// 在 Windows Release 构建中隐藏默认控制台黑窗
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // 毫秒级无窗 CLI 分支：在 Tauri / WebView 初始化前直接拦截 Claude Code statusLine 桥接与卸载清理调用
    if std::env::args().any(|arg| arg == fd_claude_guard_lib::account_audit::statusline_bridge::STATUSLINE_BRIDGE_ARG) {
        fd_claude_guard_lib::account_audit::statusline_bridge::run_statusline_bridge_cli();
        return;
    }
    if std::env::args().any(|arg| arg == fd_claude_guard_lib::account_audit::statusline_bridge::UNINSTALL_CLEANUP_ARG) {
        fd_claude_guard_lib::account_audit::statusline_bridge::run_uninstall_cleanup_cli();
        return;
    }
    fd_claude_guard_lib::run();
}
