use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const ROUTINE_PREFLIGHT_MIN_INTERVAL: Duration = Duration::from_secs(120);
const SHOW_MAIN_WINDOW_LOG_DEBOUNCE: Duration = Duration::from_secs(3);

/// 3 秒防抖判定：抑制短时间内重复点击托盘/HUD 唤起主控制台造成的日志刷屏（不影响窗口展示与导航）
pub(crate) fn should_log_show_main_window_at(
    last_logged: &mut Option<Instant>,
    now: Instant,
) -> bool {
    if let Some(prev) = *last_logged {
        if now.saturating_duration_since(prev) < SHOW_MAIN_WINDOW_LOG_DEBOUNCE {
            return false;
        }
    }
    *last_logged = Some(now);
    true
}

/// 带全局防抖窗口记录主控制台唤起日志（3 秒内重复点击仅记一次）
pub(crate) fn log_show_main_window_debounced(tab: &str) {
    static LAST_SHOW_MAIN_LOG_AT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    let should_log = LAST_SHOW_MAIN_LOG_AT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map(|mut g| should_log_show_main_window_at(&mut g, Instant::now()))
        .unwrap_or(true);
    if should_log {
        crate::logger::log_info("window", format!("唤起主控制台: tab={tab}"));
    }
}

/// 纯函数：判定拿到 `preflight_gate` 后是否应跳过本次后台预检刷新（消除背靠背重跑，不影响用户手动刷新）
/// - 若在等待 gate 期间已有更新的预检完成（`last_completed_at > wait_started_at`），直接复用最新结果；
/// - 若为例行巡检且距上次预检完成不足 2 分钟，跳过本次例行巡检。
pub(crate) fn should_skip_background_preflight(
    wait_started_at: Instant,
    last_completed_at: Option<Instant>,
    now: Instant,
    is_routine_poll: bool,
) -> Option<&'static str> {
    let last_ts = last_completed_at?;
    if last_ts > wait_started_at {
        return Some("等待预检门锁期间已有更新结果完成，直接复用最新体检快照");
    }
    if is_routine_poll
        && now.saturating_duration_since(last_ts) < ROUTINE_PREFLIGHT_MIN_INTERVAL
    {
        return Some("距上次体检完成不足 2 分钟，跳过本次例行巡检");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_preflight_dedup_reuses_fresh_result_and_skips_recent_routine_poll() {
        let base = Instant::now();
        let t1 = base + Duration::from_secs(10);
        let t2 = base + Duration::from_secs(15);
        let t_late = base + Duration::from_secs(140);

        assert!(should_skip_background_preflight(base, None, t1, false).is_none());
        assert!(should_skip_background_preflight(base, None, t1, true).is_none());

        assert!(should_skip_background_preflight(base, Some(t1), t2, false).is_some());
        assert!(should_skip_background_preflight(base, Some(t1), t2, true).is_some());

        assert!(should_skip_background_preflight(t2, Some(t1), t2, false).is_none());

        assert!(should_skip_background_preflight(t2, Some(t1), t2, true).is_some());
        assert!(should_skip_background_preflight(t_late, Some(t1), t_late, true).is_none());
    }

    #[test]
    fn show_main_window_log_debounces_within_three_seconds() {
        let base = Instant::now();
        let mut last = None;

        assert!(should_log_show_main_window_at(&mut last, base));
        assert!(!should_log_show_main_window_at(
            &mut last,
            base + Duration::from_millis(2999)
        ));
        assert!(should_log_show_main_window_at(
            &mut last,
            base + Duration::from_secs(3)
        ));
    }
}
