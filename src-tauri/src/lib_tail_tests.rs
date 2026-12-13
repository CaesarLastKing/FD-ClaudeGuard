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
