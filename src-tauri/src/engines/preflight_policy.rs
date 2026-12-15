use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const ROUTINE_PREFLIGHT_MIN_INTERVAL: Duration = Duration::from_secs(120);
const SHOW_MAIN_WINDOW_LOG_DEBOUNCE: Duration = Duration::from_secs(3);
/// 定时全量外网巡检实际执行周期（2 拍 × FULL_AUDIT_INTERVAL_MS = 30 分钟）
pub const SCHEDULED_FULL_AUDIT_INTERVAL_MS: u64 = crate::protocol::FULL_AUDIT_INTERVAL_MS * 2;
/// 定时全量巡检顺延步长（5 分钟）：深度核验进行中或窗口可见需避让时顺延倒计时，防止前端逾期卡死「自动巡检中...」
pub const SCHEDULED_FULL_AUDIT_DEFER_MS: u64 = 5 * 60 * 1000;
/// 主控制台自托盘隐藏态恢复前台时，体检快照过期触发异步即时复检的阈值（15 分钟）
pub const WINDOW_SHOW_STALE_PREFLIGHT_SECS: u64 = 15 * 60;

/// 纯函数：主控制台从托盘隐藏态恢复显示时，判定是否因体检快照缺失或已过期（>= 15 分钟）触发异步复检
pub(crate) fn should_refresh_preflight_on_window_show(last_elapsed: Option<Duration>) -> bool {
    last_elapsed.is_none_or(|d| d >= Duration::from_secs(WINDOW_SHOW_STALE_PREFLIGHT_SECS))
}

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
        .unwrap_or(true); // 锁中毒时宁可多记一条唤起日志（Fail-Open 于日志而非行为）
    if should_log {
        crate::logger::log_info("window", format!("唤起主控制台: tab={tab}"));
    }
}

/// 纯函数：判定拿到 `preflight_gate` 后是否应跳过本次后台预检刷新（消除背靠背重跑，且绝不吞掉早于事件启动的旧预检导致的 TOCTOU 复检）
/// - 事件驱动安全复检（`!is_routine_poll`）：仅当上一轮预检在等待开始之后才启动采样（`last_started_at >= wait_started_at`）时才复用；
/// - 例行巡检（`is_routine_poll`）：等待期间有更新结果完成或距上次完成不足 2 分钟时跳过。
pub(crate) fn should_skip_background_preflight(
    wait_started_at: Instant,
    last_started_at: Option<Instant>,
    last_completed_at: Option<Instant>,
    now: Instant,
    is_routine_poll: bool,
) -> Option<&'static str> {
    if !is_routine_poll {
        if let Some(started) = last_started_at {
            if started >= wait_started_at {
                return Some("等待预检门锁期间已有更新一轮预检启动并完成，直接复用最新体检快照");
            }
        }
        return None;
    }
    let last_ts = last_completed_at?;
    if last_ts > wait_started_at {
        return Some("等待预检门锁期间已有更新结果完成，直接复用最新体检快照");
    }
    if now.saturating_duration_since(last_ts) < ROUTINE_PREFLIGHT_MIN_INTERVAL {
        return Some("距上次体检完成不足 2 分钟，跳过本次例行巡检");
    }
    None
}

/// 锚定 `next_full_audit_epoch_ms` 的定时全量巡检判定动作（消除独立计时器与控制台倒计时漂移）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScheduledAuditAction {
    /// 尚未到达快照记录的下次全量巡检时间点，继续等待
    Wait,
    /// 已到点但深度节点核验进行中，或无 Claude 进程且主窗口隐藏待机，暂缓/顺延
    Defer,
    /// 已到点且满足活跃条件，立即执行全量复核
    Run,
}

/// 纯函数：基于快照锚点 `next_audit_ms` 判定例行全量外网巡检动作：
/// - `now_ms < next_audit_ms` → `Wait`（手动预检重置倒计时后自然回到 `Wait`）；
/// - 已到点但 `deep_audit_running` 或（无进程且主窗口隐藏）→ `Defer`；
/// - 其余情况 → `Run`。
pub(crate) fn decide_anchored_full_audit(
    now_ms: u64,
    next_audit_ms: u64,
    bg_claude_procs: u32,
    main_window_visible: bool,
    deep_audit_running: bool,
) -> ScheduledAuditAction {
    if now_ms < next_audit_ms {
        return ScheduledAuditAction::Wait;
    }
    if deep_audit_running || (bg_claude_procs == 0 && !main_window_visible) {
        return ScheduledAuditAction::Defer;
    }
    ScheduledAuditAction::Run
}

/// 运行中预检完成后风险分级处置动作（A 级致命泄露自动 4 层热熔断；B 级非断链必须项醒目警示不清退；C 级建议项忽略）
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuntimePreflightAction {
    None,
    HotKillSwitch(String),
    NotifyMustFail(Vec<String>),
}

/// 纯函数：根据完整预检报告对运行中的 Claude 执行 A/B/C 三级风险处置判定（从 `lib.rs` 抽离减重）
pub(crate) fn evaluate_preflight_runtime_risk(
    report: &crate::state::PreflightReport,
    clash_online: bool,
    bg_claude_procs: u32,
    auto_kill_switch: bool,
    deep_audit_running: bool,
    already_in_killswitch: bool,
) -> RuntimePreflightAction {
    if bg_claude_procs == 0 || deep_audit_running || already_in_killswitch {
        return RuntimePreflightAction::None;
    }

    let failed_must: Vec<&crate::state::PreflightItem> = report
        .items
        .iter()
        .filter(|i| {
            i.part == crate::state::CheckPart::Must && i.status == crate::state::CheckStatus::Fail
        })
        .collect();
    if failed_must.is_empty() {
        return RuntimePreflightAction::None;
    }

    let mut level_a_reason: Option<String> = None;
    for item in &failed_must {
        match item.id.as_str() {
            "node_proxy" if !clash_online => {
                level_a_reason = Some("Claude 运行中预检确认代理引擎离线".into());
                break;
            }
            "node_tun" => {
                level_a_reason = Some("Claude 运行中预检确认 Clash TUN 虚拟网卡未接管".into());
                break;
            }
            "node_dns" => {
                level_a_reason = Some("Claude 运行中预检确认 Clash Fake-IP DNS 防泄漏失效".into());
                break;
            }
            "node_group" if item.is_kill_item => {
                level_a_reason = Some(format!(
                    "Claude 运行中预检确认策略组失守（{}）",
                    item.summary
                ));
                break;
            }
            "node_geo" if item.is_kill_item => {
                level_a_reason = Some(format!(
                    "Claude 运行中实测出口落入高危/禁区（{}）",
                    item.summary
                ));
                break;
            }
            "sys_ipv6" if item.is_kill_item => {
                level_a_reason = Some(format!(
                    "Claude 运行中实测公网 IPv6 直连旁路泄漏（{}）",
                    item.summary
                ));
                break;
            }
            _ => {}
        }
    }

    if let Some(reason) = level_a_reason {
        if auto_kill_switch {
            return RuntimePreflightAction::HotKillSwitch(reason);
        }
        return RuntimePreflightAction::NotifyMustFail(
            failed_must.iter().map(|i| i.title.clone()).collect(),
        );
    }

    RuntimePreflightAction::NotifyMustFail(failed_must.iter().map(|i| i.title.clone()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_preflight_dedup_reuses_fresh_result_and_skips_recent_routine_poll() {
        let base = Instant::now();
        let t_before = base;
        let t_wait = base + Duration::from_secs(5);
        let t_after_start = base + Duration::from_secs(6);
        let t_done = base + Duration::from_secs(10);
        let t_late = base + Duration::from_secs(140);

        assert!(should_skip_background_preflight(t_wait, None, None, t_done, false).is_none());
        assert!(should_skip_background_preflight(t_wait, None, None, t_done, true).is_none());

        // 负例回归：上一轮预检早于 wait_started_at 启动、虽晚于 wait_started_at 完成，非例行安全复检绝不可跳过（防 TOCTOU）
        assert!(should_skip_background_preflight(t_wait, Some(t_before), Some(t_done), t_done, false).is_none());
        // 仅当上一轮预检是在 wait_started_at 之后启动的，才允许非例行复检复用跳过
        assert!(should_skip_background_preflight(t_wait, Some(t_after_start), Some(t_done), t_done, false).is_some());

        // 例行巡检：等待期间有新结果或距上次完成 < 2 分钟均跳过，满 2 分钟放行
        assert!(should_skip_background_preflight(t_wait, Some(t_before), Some(t_done), t_done, true).is_some());
        assert!(should_skip_background_preflight(t_done, Some(t_before), Some(t_done), t_done, true).is_some());
        assert!(should_skip_background_preflight(t_late, Some(t_before), Some(t_done), t_late, true).is_none());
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

    #[test]
    fn anchored_full_audit_handles_wait_defer_run_and_manual_reset() {
        let base_ms: u64 = 1_700_000_000_000;
        let next_ms = base_ms + SCHEDULED_FULL_AUDIT_INTERVAL_MS;

        // 1. 未到点：无论是否活跃均返回 Wait
        assert_eq!(
            decide_anchored_full_audit(next_ms - 1, next_ms, 2, true, false),
            ScheduledAuditAction::Wait
        );
        assert_eq!(
            decide_anchored_full_audit(base_ms, next_ms, 0, false, true),
            ScheduledAuditAction::Wait
        );

        // 2. 到点但深度审计运行中：返回 Defer（即使有进程且窗口可见）
        assert_eq!(
            decide_anchored_full_audit(next_ms, next_ms, 2, true, true),
            ScheduledAuditAction::Defer
        );

        // 3. 到点但无进程且主窗口托盘隐藏待机：返回 Defer
        assert_eq!(
            decide_anchored_full_audit(next_ms + 60_000, next_ms, 0, false, false),
            ScheduledAuditAction::Defer
        );

        // 4. 到点且满足活跃条件（有进程或主窗口可见）：返回 Run
        assert_eq!(
            decide_anchored_full_audit(next_ms, next_ms, 1, false, false),
            ScheduledAuditAction::Run
        );
        assert_eq!(
            decide_anchored_full_audit(next_ms + 1_000, next_ms, 0, true, false),
            ScheduledAuditAction::Run
        );

        // 5. 手动预检重置倒计时（新的 next_audit_ms = now + 30m）：立即可回到 Wait，不会背靠背重跑
        let manual_reset_next = (next_ms + 1_000) + SCHEDULED_FULL_AUDIT_INTERVAL_MS;
        assert_eq!(
            decide_anchored_full_audit(next_ms + 61_000, manual_reset_next, 1, true, false),
            ScheduledAuditAction::Wait
        );
    }

    #[test]
    fn window_show_stale_preflight_refreshes_when_missing_or_at_least_15m() {
        assert_eq!(
            SCHEDULED_FULL_AUDIT_INTERVAL_MS,
            crate::protocol::FULL_AUDIT_INTERVAL_MS * 2
        );
        assert!(should_refresh_preflight_on_window_show(None));
        assert!(!should_refresh_preflight_on_window_show(Some(
            Duration::from_secs(WINDOW_SHOW_STALE_PREFLIGHT_SECS - 1)
        )));
        assert!(should_refresh_preflight_on_window_show(Some(
            Duration::from_secs(WINDOW_SHOW_STALE_PREFLIGHT_SECS)
        )));
        assert!(should_refresh_preflight_on_window_show(Some(
            Duration::from_secs(WINDOW_SHOW_STALE_PREFLIGHT_SECS + 600)
        )));
    }
}
