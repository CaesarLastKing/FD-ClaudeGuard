use std::time::Duration;

const CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS: u64 = 60;
#[cfg(not(windows))]
const CLAUDE_LOG_WATCH_NON_WINDOWS_POLL_SECS: u64 = 5;

/// Claude 日志变更事件接收器（自动排空并合并同一拍内积压的多次变更，返回最新指纹）
pub(crate) struct ClaudeLogWatchRx {
    rx: tokio::sync::mpsc::UnboundedReceiver<(u64, u64)>,
}

impl ClaudeLogWatchRx {
    pub(crate) fn spawn(initial_fp: (u64, u64)) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
        spawn_claude_log_fs_watcher(tx, initial_fp);
        Self { rx }
    }

    pub(crate) async fn recv_latest(&mut self) -> Option<(u64, u64)> {
        let mut latest = self.rx.recv().await?;
        while let Ok(newer) = self.rx.try_recv() {
            latest = newer;
        }
        Some(latest)
    }
}

/// 启动 Claude 日志目录零轮询监听（Windows 下采用 `FindFirstChangeNotificationW` 事件驱动 + 60s 低频兜底对账；非 Windows 5s 兜底）
pub(crate) fn spawn_claude_log_fs_watcher(
    tx: tokio::sync::mpsc::UnboundedSender<(u64, u64)>,
    initial_fp: (u64, u64),
) {
    #[cfg(windows)]
    {
        spawn_windows_claude_log_fs_notifier(tx, initial_fp);
    }
    #[cfg(not(windows))]
    {
        tauri::async_runtime::spawn(async move {
            let mut last_seen_fp = initial_fp;
            loop {
                tokio::time::sleep(Duration::from_secs(CLAUDE_LOG_WATCH_NON_WINDOWS_POLL_SECS))
                    .await;
                if tx.is_closed() {
                    break;
                }
                let fp = tokio::task::spawn_blocking(crate::watchdog::claude_logs_fingerprint)
                    .await
                    .unwrap_or(last_seen_fp);
                if fp != last_seen_fp {
                    last_seen_fp = fp;
                    if tx.send(fp).is_err() {
                        break;
                    }
                }
            }
        });
    }
}

/// Windows 原生 `FindFirstChangeNotificationW` Claude 日志目录零轮询监听线程（参照 v0.4.39 额度同步实现，保留 60s 低频兜底对账）
#[cfg(windows)]
fn spawn_windows_claude_log_fs_notifier(
    tx: tokio::sync::mpsc::UnboundedSender<(u64, u64)>,
    initial_fp: (u64, u64),
) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    };
    use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

    struct LogWatchHandles(Vec<HANDLE>);
    impl Drop for LogWatchHandles {
        fn drop(&mut self) {
            for h in self.0.drain(..) {
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    unsafe {
                        FindCloseChangeNotification(h);
                    }
                }
            }
        }
    }

    let _ = std::thread::Builder::new()
        .name("fd-claude-log-os-watch".into())
        .spawn(move || {
            let mut last_seen_fp = initial_fp;
            let flags = FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE;
            let wait_timeout_ms = (CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS * 1000) as u32;

            loop {
                if tx.is_closed() {
                    return;
                }
                let watch_dirs = crate::watchdog::discover_existing_claude_log_dirs(true);
                let mut handles = LogWatchHandles(Vec::new());
                for dir in watch_dirs.iter().take(64) {
                    let wide: Vec<u16> = OsStr::new(dir)
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    let h = unsafe { FindFirstChangeNotificationW(wide.as_ptr(), 0, flags) };
                    if !h.is_null() && h != INVALID_HANDLE_VALUE {
                        handles.0.push(h);
                    }
                }

                if handles.0.is_empty() {
                    // 目标日志目录尚未创建时安静休眠至下个低频兜底窗口，醒来后重新发现新建目录并对账
                    std::thread::sleep(Duration::from_secs(
                        CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS,
                    ));
                    if tx.is_closed() {
                        return;
                    }
                    let fp = crate::watchdog::claude_logs_fingerprint();
                    if fp != last_seen_fp {
                        last_seen_fp = fp;
                        if tx.send(fp).is_err() {
                            break;
                        }
                    }
                    continue;
                }

                loop {
                    let wait_res = unsafe {
                        WaitForMultipleObjects(
                            handles.0.len() as u32,
                            handles.0.as_ptr(),
                            0,
                            wait_timeout_ms,
                        )
                    };

                    if wait_res == WAIT_TIMEOUT {
                        if tx.is_closed() {
                            return;
                        }
                        let fp = crate::watchdog::claude_logs_fingerprint();
                        if fp != last_seen_fp {
                            last_seen_fp = fp;
                            if tx.send(fp).is_err() {
                                return;
                            }
                        }
                        // 退出内层重建句柄，以感知新安装/新建的 Claude 日志目录
                        break;
                    }

                    if wait_res == WAIT_FAILED {
                        std::thread::sleep(Duration::from_secs(5));
                        break;
                    }

                    if let Some(idx) = wait_res
                        .checked_sub(WAIT_OBJECT_0)
                        .map(|i| i as usize)
                        .filter(|&i| i < handles.0.len())
                    {
                        // 150ms 突发写合并退避：吸收连续刷盘事件，同时比原先 1s 轮询更快发现异常日志
                        std::thread::sleep(Duration::from_millis(150));
                        let renewed = unsafe { FindNextChangeNotification(handles.0[idx]) != 0 };
                        let fp = crate::watchdog::claude_logs_fingerprint();
                        if fp != last_seen_fp {
                            last_seen_fp = fp;
                            if tx.send(fp).is_err() {
                                return;
                            }
                        }
                        if !renewed {
                            std::thread::sleep(Duration::from_secs(2));
                            break;
                        }
                    } else {
                        std::thread::sleep(Duration::from_secs(2));
                        break;
                    }
                }
            }
        });
}
