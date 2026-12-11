//! 正常退出单一原语：先有界 flush 异步日志，再请求 Tauri 退出，并启动硬退出兜底线程。

use std::time::Duration;
use tauri::AppHandle;

/// 退出前有界刷新日志（`flush_logger` 内部最多约 200ms 入队 + 300ms 等 ack，不会拖过 1s）。
pub fn flush_and_exit(app: &AppHandle) {
    crate::logger::flush_logger();
    app.exit(0);
    // 兜底硬退出：确保后台 tokio 协程与 WebView2 句柄不拖尾残留进程。
    // 此处不再二次 flush：stop 心跳 1.2s + 首次 flush ≤0.5s + 250ms 已逼近 2s 退出红线，二次有界 flush 可能越线
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(250));
        std::process::exit(0);
    });
}
