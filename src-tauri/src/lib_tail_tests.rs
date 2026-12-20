use super::{
    should_emit_startup_stall, QuotaSyncHourlyCounters, StartupStage, StartupWatchdogState,
    STARTUP_STALL_THRESHOLD_MS,
};

#[test]
fn quota_sync_hourly_counters_tracks_triggers_debounce_merges_and_statusline_skips() {
    let mut counters = QuotaSyncHourlyCounters::new(10);
    counters.record_event(false);
    counters.record_event(true);
    counters.record_event(true);
    counters.record_debounce_fire(true);
    counters.record_event(false);
    counters.record_debounce_fire(false);

    let h1 = counters.roll_hourly_snapshot(27);
    assert_eq!(h1.event_triggers, 4);
    assert_eq!(h1.debounce_merged, 2);
    assert_eq!(h1.sync_executed, 1);
    assert_eq!(h1.debounce_noop_skips, 1);
    assert_eq!(h1.statusline_same_value_skips, 17);

    let h2 = counters.roll_hourly_snapshot(3);
    assert_eq!(h2.event_triggers, 0);
    assert_eq!(h2.debounce_merged, 0);
    assert_eq!(h2.statusline_same_value_skips, 3);
}

#[test]
fn startup_stall_watchdog_threshold_and_stage_transitions() {
    assert!(!should_emit_startup_stall(false, 0, STARTUP_STALL_THRESHOLD_MS));
    assert!(!should_emit_startup_stall(false, 29_999, STARTUP_STALL_THRESHOLD_MS));
    assert!(should_emit_startup_stall(false, 30_000, STARTUP_STALL_THRESHOLD_MS));
    assert!(should_emit_startup_stall(false, 406_000, STARTUP_STALL_THRESHOLD_MS));
    assert!(!should_emit_startup_stall(true, 60_000, STARTUP_STALL_THRESHOLD_MS));

    let st = StartupWatchdogState::new(std::time::Instant::now());
    assert_eq!(st.current_stage(), StartupStage::ProcessInit);
    assert!(!st.is_completed());
    st.set_stage(StartupStage::TauriBuilderInit);
    assert_eq!(st.current_stage().as_str(), "tauri_builder_webview_init");
    st.set_stage(StartupStage::WindowsInit);
    assert_eq!(st.current_stage().as_str(), "windows_and_tray_init");
    st.mark_completed();
    assert!(st.is_completed());
    assert_eq!(st.current_stage(), StartupStage::Completed);
}

#[test]
fn f1_post_fix_runtime_risk_contract_and_snapshot_rev_consistency() {
    use crate::config::AppConfig;
    use crate::engines::preflight_policy::{
        evaluate_preflight_runtime_risk, RuntimePreflightAction,
    };
    use crate::snapshot_store::SnapshotStore;
    use crate::state::{
        build_initial_snapshot, CheckPart, CheckStatus, PreflightItem, PreflightReport,
    };

    let dns_fail_report = PreflightReport {
        checked_at: "2026-12-13T12:00:00Z".into(),
        stage: "fix_recheck".into(),
        items: vec![PreflightItem {
            id: "node_dns".into(),
            part: CheckPart::Must,
            cat: "network".into(),
            icon: "dns".into(),
            mode: "auto".into(),
            title: "DNS 防污染".into(),
            status: CheckStatus::Fail,
            summary: "DNS 泄露".into(),
            evidence: String::new(),
            guide: String::new(),
            fix_label: None,
            is_kill_item: true,
            is_failover: false,
        }],
    };

    // 1. 修复复测后必检 DNS 仍失败且 Claude 存活：auto_ks=true 必须返回 HotKillSwitch，auto_ks=false 必须返回 NotifyMustFail
    assert!(matches!(
        evaluate_preflight_runtime_risk(&dns_fail_report, true, 2, true, false, false),
        RuntimePreflightAction::HotKillSwitch(_)
    ));
    assert!(matches!(
        evaluate_preflight_runtime_risk(&dns_fail_report, true, 2, false, false, false),
        RuntimePreflightAction::NotifyMustFail(_)
    ));

    // 2. 快照提交 -> 热熔断推进 rev -> 回读最新快照必须与最新已广播 rev 及 kill_switch_active=true 严格一致
    let init_snap = build_initial_snapshot(&AppConfig::default());
    let store = SnapshotStore::new(init_snap.clone());
    let committed = store.commit_replaced(init_snap, |_| {});
    assert_eq!(committed.rev, 1);
    assert!(!committed.kill_switch_active);

    let after_ks = store.mutate(|s| {
        s.kill_switch_active = true;
        s.status_label = "已自动熔断".into();
    });
    let returned_to_ipc = store.snapshot_clone();
    assert_eq!(returned_to_ipc.rev, after_ks.rev);
    assert_eq!(returned_to_ipc.rev, 2);
    assert!(returned_to_ipc.kill_switch_active);
}

#[test]
fn hud_move_worker_release_or_reacquire_closes_toctou_exit_window() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    // 1. 常规静止退出：seq == observed -> 释放 scheduled=false 并返回 false 安全退出
    let scheduled = AtomicBool::new(true);
    let seq = AtomicU64::new(5);
    assert!(!super::release_or_reacquire_hud_move_worker(&scheduled, &seq, 5));
    assert!(!scheduled.load(Ordering::SeqCst));

    // 2. 退出窗口期内主线程推入新移动（seq 推进至 6，主线程 CAS 因旧 true 失败未拉起新任务）-> 旧任务自动重获 scheduled=true 继续循环
    let scheduled_race = AtomicBool::new(true);
    let seq_race = AtomicU64::new(6);
    assert!(super::release_or_reacquire_hud_move_worker(&scheduled_race, &seq_race, 5));
    assert!(scheduled_race.load(Ordering::SeqCst));
}

#[test]
fn nd02_internal_reload_exempts_jitter_without_blocking_intentional_fix_switch() {
    // 非主动切换 + 处于内部热重载宽限窗口：豁免 ND-02 并阻断瞬时回落节点覆写基线
    assert!(super::should_exempt_internal_reload_jitter(false, true));
    // 修复事务本身主动切换到健康节点（intentional=true）：绝不走抖动跳过基线分支，允许正常持久化新锁定基线
    assert!(!super::should_exempt_internal_reload_jitter(true, true));
    assert!(!super::should_exempt_internal_reload_jitter(true, false));
    assert!(!super::should_exempt_internal_reload_jitter(false, false));
}
