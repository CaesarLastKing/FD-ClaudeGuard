use crate::killswitch::obs;
use std::time::Duration;

/// 事件源异常留痕（节流 60s）：`reason` 为稳定原因码，附带 OS 错误码便于复盘
#[cfg(windows)]
fn watch_fail(event: &str, reason: &str, scope: &str, detail: &str) {
    let os = std::io::Error::last_os_error();
    obs::failure("log_watch", event, reason, scope, None, format!("{detail} os_error={os}"));
}

const CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS: u64 = 60;
#[cfg(not(windows))]
const CLAUDE_LOG_WATCH_NON_WINDOWS_POLL_SECS: u64 = 5;
/// `WaitForMultipleObjects` 句柄上限 64，其中 1 个槽留给停止事件
#[cfg(any(windows, test))]
const MAX_WATCH_DIRS: usize = 63;

/// 停止句柄：Windows 为 manual-reset 事件，非 Windows 为空
#[cfg(windows)]
pub(crate) type LogWatchStop = Option<std::sync::Arc<StopEvent>>;
#[cfg(not(windows))]
pub(crate) type LogWatchStop = ();

/// 距上次刷新目录列表已满兜底窗口则必须刷新（持续写入期也不得饿死新目录发现）
#[cfg(any(windows, test))]
fn should_refresh_dirs(elapsed: Duration) -> bool {
    elapsed >= Duration::from_secs(CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS)
}

/// 距下次强制刷新还剩多少毫秒（至少 1ms，防 0 变成非阻塞忙轮询）
#[cfg(any(windows, test))]
fn remaining_wait_ms(elapsed: Duration) -> u32 {
    let total = CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS * 1000;
    let spent = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    total.saturating_sub(spent).max(1) as u32
}

/// 目录列表截断到 `MAX_WATCH_DIRS`，为停止事件保留槽位
#[cfg(any(windows, test))]
fn cap_watch_dirs<T>(dirs: &[T]) -> &[T] {
    &dirs[..dirs.len().min(MAX_WATCH_DIRS)]
}

/// manual-reset 停止事件（`Arc` 共享：监听线程与接收端各持一份，最后一个释放者负责 `CloseHandle`）
#[cfg(windows)]
pub(crate) struct StopEvent(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for StopEvent {}
#[cfg(windows)]
unsafe impl Sync for StopEvent {}
#[cfg(windows)]
impl StopEvent {
    fn new() -> Option<Self> {
        let h = unsafe {
            windows_sys::Win32::System::Threading::CreateEventW(
                std::ptr::null(),
                1,
                0,
                std::ptr::null(),
            )
        };
        if h.is_null() {
            None
        } else {
            Some(Self(h))
        }
    }

    pub(crate) fn signal(&self) {
        if unsafe { windows_sys::Win32::System::Threading::SetEvent(self.0) } == 0 {
            watch_fail("stop_signal_failed", "set_event_failed", "", "SetEvent 失败，监听线程将滞留至兜底窗口");
        }
    }
}
#[cfg(windows)]
impl Drop for StopEvent {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Claude 日志变更事件接收器（自动排空并合并同一拍内积压的多次变更，返回最新指纹）
pub(crate) struct ClaudeLogWatchRx {
    rx: tokio::sync::mpsc::UnboundedReceiver<(u64, u64)>,
    #[cfg_attr(not(windows), allow(dead_code))]
    stop: LogWatchStop,
}

impl Drop for ClaudeLogWatchRx {
    fn drop(&mut self) {
        // 接收端销毁即唤醒监听线程退出，避免线程与目录句柄滞留最长 60s
        #[cfg(windows)]
        if let Some(stop) = &self.stop {
            stop.signal();
        }
    }
}

impl ClaudeLogWatchRx {
    pub(crate) fn spawn(initial_fp: (u64, u64)) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<(u64, u64)>();
        let stop = spawn_claude_log_fs_watcher(tx, initial_fp);
        Self { rx, stop }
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
) -> LogWatchStop {
    #[cfg(windows)]
    {
        spawn_windows_claude_log_fs_notifier(tx, initial_fp)
    }
    #[cfg(not(windows))]
    {
        // 非 Windows 轮询任务随 `tx.is_closed()` 自然退出，无需停止事件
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
                    .unwrap_or_else(|e| {
                        obs::join_failed("log_watch", "fingerprint_join", &e);
                        last_seen_fp
                    });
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

/// Windows 原生 `FindFirstChangeNotificationW` Claude 日志目录零轮询监听线程（保留 60s 低频兜底对账；停止事件放在等待数组首位）
#[cfg(windows)]
fn spawn_windows_claude_log_fs_notifier(
    tx: tokio::sync::mpsc::UnboundedSender<(u64, u64)>,
    initial_fp: (u64, u64),
) -> LogWatchStop {
    // release 为 panic=abort：停止事件创建失败（句柄耗尽等）绝不 panic，降级为无停止事件监听（退出最多滞留一个兜底窗口）
    let stop = StopEvent::new().map(std::sync::Arc::new);
    if stop.is_none() {
        crate::logger::log_warn("log_watch", "CreateEventW 创建停止事件失败，降级为无停止事件监听");
    }
    let stop_thread = stop.clone();
    if let Err(e) = std::thread::Builder::new()
        .name("fd-claude-log-os-watch".into())
        .spawn(move || windows_log_watch_loop(tx, initial_fp, stop_thread.as_deref()))
    {
        // 线程拉起失败 = 日志异常识别零监听，必须留证据（调用方仍靠其它兜底路径）
        obs::swallow("log_watch", "watch_thread_spawn_failed", "spawn_failed", &e);
    }
    stop
}

/// 目录变更句柄集合（Drop 时逐个 `FindCloseChangeNotification`，覆盖所有退出路径）
#[cfg(windows)]
struct LogWatchHandles(Vec<windows_sys::Win32::Foundation::HANDLE>);
#[cfg(windows)]
impl Drop for LogWatchHandles {
    fn drop(&mut self) {
        for h in self.0.drain(..) {
            if !h.is_null() && h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                unsafe {
                    windows_sys::Win32::Storage::FileSystem::FindCloseChangeNotification(h);
                }
            }
        }
    }
}

/// 对账：指纹变化则推送；接收端已关闭返回 false
#[cfg(windows)]
fn reconcile_fp(
    tx: &tokio::sync::mpsc::UnboundedSender<(u64, u64)>,
    last_seen_fp: &mut (u64, u64),
) -> bool {
    let fp = crate::watchdog::claude_logs_fingerprint();
    if fp != *last_seen_fp {
        *last_seen_fp = fp;
        // 发送失败 = 接收端已销毁（正常退出路径），调用方据 false 结束线程，无需记录
        return tx.send(fp).is_ok();
    }
    true
}

#[cfg(windows)]
fn open_dir_handles(flags: u32) -> LogWatchHandles {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::FindFirstChangeNotificationW;

    let watch_dirs = crate::watchdog::discover_existing_claude_log_dirs(true);
    let mut handles = LogWatchHandles(Vec::new());
    for dir in cap_watch_dirs(&watch_dirs) {
        let wide: Vec<u16> = OsStr::new(dir)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe { FindFirstChangeNotificationW(wide.as_ptr(), 0, flags) };
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            handles.0.push(h);
        } else {
            let leaf = std::path::Path::new(dir).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            watch_fail("watch_handle_open_failed", "invalid_handle", &leaf, &format!("FindFirstChangeNotificationW 失败 dir_leaf={leaf}"));
        }
    }
    handles
}

#[cfg(windows)]
fn windows_log_watch_loop(
    tx: tokio::sync::mpsc::UnboundedSender<(u64, u64)>,
    initial_fp: (u64, u64),
    stop: Option<&StopEvent>,
) {
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Storage::FileSystem::{
        FindNextChangeNotification, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_NOTIFY_CHANGE_SIZE,
    };
    use windows_sys::Win32::System::Threading::{WaitForMultipleObjects, WaitForSingleObject};

    let mut last_seen_fp = initial_fp;
    let flags =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE;

    loop {
        if tx.is_closed() {
            return;
        }
        let handles = open_dir_handles(flags);
        let refreshed_at = Instant::now();

        if handles.0.is_empty() {
            // 目标日志目录尚未创建：等待停止事件或下个低频兜底窗口，醒来后重新发现目录并对账
            obs::note("INFO", "log_watch", "no_watch_dirs", "", None, "无可监听的 Claude 日志目录，进入兜底等待", None);
            let wait_ms = (CLAUDE_LOG_WATCH_FALLBACK_RECONCILE_SECS * 1000) as u32;
            let r = match stop {
                Some(ev) => unsafe { WaitForSingleObject(ev.0, wait_ms) },
                None => {
                    std::thread::sleep(Duration::from_millis(u64::from(wait_ms)));
                    WAIT_TIMEOUT
                }
            };
            if r == WAIT_OBJECT_0 {
                return; // 收到停止事件
            }
            if r != WAIT_TIMEOUT {
                // WAIT_FAILED 等异常：绝不让监听线程永久退出（否则日志异常识别静默停摆），退避后重试
                watch_fail("wait_failed", "wait_failed", "idle", &format!("等待停止事件异常 (r={r})，5s 后重试"));
                std::thread::sleep(Duration::from_secs(5));
            }
            if tx.is_closed() || !reconcile_fp(&tx, &mut last_seen_fp) {
                return;
            }
            continue;
        }

        // 等待数组：[停止事件, 目录句柄...]，停止事件在索引 0 以保证同时触发时优先退出（降级态无停止事件）
        let mut wait_set: Vec<HANDLE> = Vec::with_capacity(1 + handles.0.len());
        if let Some(ev) = stop {
            wait_set.push(ev.0);
        }
        wait_set.extend(handles.0.iter().copied());

        loop {
            let wait_res = unsafe {
                WaitForMultipleObjects(
                    wait_set.len() as u32,
                    wait_set.as_ptr(),
                    0,
                    remaining_wait_ms(refreshed_at.elapsed()),
                )
            };

            if wait_res == WAIT_TIMEOUT {
                if tx.is_closed() || !reconcile_fp(&tx, &mut last_seen_fp) {
                    return;
                }
                break; // 重建句柄，感知新建日志目录
            }
            if wait_res == WAIT_FAILED {
                watch_fail("wait_failed", "wait_failed", "multi", &format!("WaitForMultipleObjects 失败 handles={}，5s 后重建句柄", wait_set.len()));
                std::thread::sleep(Duration::from_secs(5));
                break;
            }
            let idx = wait_res.wrapping_sub(WAIT_OBJECT_0) as usize;
            if idx == 0 && stop.is_some() {
                return; // 收到停止事件
            }
            if idx >= wait_set.len() {
                watch_fail("wait_abnormal", "abandoned_or_unknown", "multi", &format!("等待返回值异常 r={wait_res} handles={}，2s 后重建句柄", wait_set.len()));
                std::thread::sleep(Duration::from_secs(2));
                break;
            }
            // 150ms 突发写合并退避：吸收连续刷盘事件
            std::thread::sleep(Duration::from_millis(150));
            let renewed = unsafe { FindNextChangeNotification(wait_set[idx]) != 0 };
            if !reconcile_fp(&tx, &mut last_seen_fp) {
                return;
            }
            if !renewed {
                watch_fail("watch_renew_failed", "invalid_handle", "", "FindNextChangeNotification 失败（句柄失效），2s 后重建句柄");
                std::thread::sleep(Duration::from_secs(2));
                break;
            }
            // 持续写入期也要按时刷新目录列表
            if should_refresh_dirs(refreshed_at.elapsed()) {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_due_after_reconcile_window_even_without_timeout() {
        assert!(!should_refresh_dirs(Duration::from_secs(59)));
        assert!(should_refresh_dirs(Duration::from_secs(60)));
        assert!(should_refresh_dirs(Duration::from_secs(600)));
    }

    #[test]
    fn remaining_wait_shrinks_and_never_zero() {
        assert_eq!(remaining_wait_ms(Duration::ZERO), 60_000);
        assert_eq!(remaining_wait_ms(Duration::from_secs(45)), 15_000);
        assert_eq!(remaining_wait_ms(Duration::from_secs(120)), 1);
    }

    #[test]
    fn dir_cap_reserves_slot_for_stop_event() {
        let dirs: Vec<u32> = (0..100).collect();
        assert_eq!(cap_watch_dirs(&dirs).len(), 63);
        assert_eq!(cap_watch_dirs(&dirs[..5]).len(), 5);
    }
}
