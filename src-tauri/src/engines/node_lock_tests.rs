use super::*;

fn group(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

const US1: &str = "🇺🇸 UnitedStates 01";
const US2: &str = "🇺🇸 UnitedStates 02";

#[test]
fn external_drift_restores_locked_node_instead_of_adopting() {
    // 实测复现：锁定 02，开机后 Clash 回落到 01，必须切回 02 而不是把锁定值改成 01
    let all = group(&[US1, US2]);
    assert_eq!(
        decide_node_lock(Some(US2), US1, &all, false, false),
        NodeLockDecision::RestoreLocked(US2.to_string())
    );
}

#[test]
fn intentional_switch_inside_fd_updates_lock() {
    let all = group(&[US1, US2]);
    assert_eq!(
        decide_node_lock(Some(US2), US1, &all, true, false),
        NodeLockDecision::AdoptCurrent
    );
}

#[test]
fn consistent_or_deep_audit_is_noop() {
    let all = group(&[US1, US2]);
    assert_eq!(decide_node_lock(Some(US2), US2, &all, false, false), NodeLockDecision::Keep);
    assert_eq!(decide_node_lock(Some(US2), US1, &all, false, true), NodeLockDecision::Keep);
    assert_eq!(decide_node_lock(Some(US2), "", &all, false, false), NodeLockDecision::Keep);
}

#[test]
fn missing_or_blocked_lock_is_never_silently_overwritten() {
    let all = group(&[US1]);
    assert_eq!(
        decide_node_lock(Some(US2), US1, &all, false, false),
        NodeLockDecision::LockedUnavailable(US2.to_string())
    );
    let all_hk = group(&[US1, "🇭🇰香港1|流媒体AI"]);
    assert_eq!(
        decide_node_lock(Some("🇭🇰香港1|流媒体AI"), US1, &all_hk, false, false),
        NodeLockDecision::LockedUnavailable("🇭🇰香港1|流媒体AI".to_string())
    );
}

#[test]
fn first_baseline_adopts_only_valid_nodes() {
    let all = group(&[US1, "DIRECT", "🇭🇰香港1|流媒体AI"]);
    assert_eq!(decide_node_lock(None, US1, &all, false, false), NodeLockDecision::AdoptCurrent);
    assert_eq!(decide_node_lock(None, "DIRECT", &all, false, false), NodeLockDecision::Keep);
    assert_eq!(
        decide_node_lock(None, "🇭🇰香港1|流媒体AI", &all, false, false),
        NodeLockDecision::Keep
    );
    // 主动切到禁区（强制忽略风险）也只保持现状，不会回切旧锁定值与用户抢节点
    assert_eq!(
        decide_node_lock(Some(US2), "🇭🇰香港1|流媒体AI", &all, true, false),
        NodeLockDecision::Keep
    );
}

#[test]
fn drift_to_blocked_or_direct_restores_lock() {
    let all = group(&[US1, US2, "DIRECT"]);
    assert_eq!(
        decide_node_lock(Some(US2), "DIRECT", &all, false, false),
        NodeLockDecision::RestoreLocked(US2.to_string())
    );
}

#[test]
fn intentional_slot_matches_only_target_node() {
    record_intentional_node_switch("node-lock-test-A");
    assert!(is_recent_intentional_node_switch("node-lock-test-A"));
    assert!(!is_recent_intentional_node_switch("node-lock-test-B"));
    assert!(is_any_recent_intentional_node_switch());
}

#[test]
fn select_locked_or_fallback_prefers_valid_lock_and_rejects_direct_or_blocked() {
    let all = group(&[US1, US2, "DIRECT"]);
    assert_eq!(
        select_locked_or_fallback(Some(US2), Some(US1), Some(&all)).as_deref(),
        Some(US2)
    );
    assert_eq!(
        select_locked_or_fallback(Some("🇺🇸 Missing"), Some(US1), Some(&all)).as_deref(),
        Some(US1)
    );
    assert_eq!(
        select_locked_or_fallback(Some("DIRECT"), Some("🇭🇰香港1|流媒体AI"), Some(&all)),
        None
    );
}

#[test]
fn guard_state_blocks_reconcile_during_freeze_or_recovery() {
    assert!(!is_reconcile_blocked_by_guard_state(false, false, false, false));
    assert!(is_reconcile_blocked_by_guard_state(true, false, false, false));
    assert!(is_reconcile_blocked_by_guard_state(false, true, false, false));
    assert!(is_reconcile_blocked_by_guard_state(false, false, true, false));
    assert!(is_reconcile_blocked_by_guard_state(false, false, false, true));
}

#[test]
fn fix_tx_tracks_switched_node_independently_of_ttl_and_clears_on_failure_or_drop() {
    {
        let _tx = begin_fix_node_switch_tx();
        assert_eq!(current_fix_tx_switched_node(), None);
        record_intentional_node_switch(US2);
        assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US2));
        clear_intentional_node_switch_if(US2);
        assert_eq!(current_fix_tx_switched_node(), None);
        assert!(!is_recent_intentional_node_switch(US2));
        record_intentional_node_switch(US1);
        assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US1));
    }
    // Drop 自动清理事务状态
    assert_eq!(current_fix_tx_switched_node(), None);
}

#[test]
fn f8_unreachable_locked_node_does_not_restore_and_healthy_node_restores_normally() {
    let all = group(&[US1, US2]);
    // 锁定节点仍在 group.all 中但测速失效：不得切回，转为 LockedUnavailable 提醒
    assert_eq!(
        decide_node_lock_with_health(Some(US2), US1, &all, false, false, Some(false)),
        NodeLockDecision::LockedUnavailable(US2.to_string())
    );
    // 锁定节点测速正常：照常切回
    assert_eq!(
        decide_node_lock_with_health(Some(US2), US1, &all, false, false, Some(true)),
        NodeLockDecision::RestoreLocked(US2.to_string())
    );
}

#[test]
fn f8_restored_notice_deduplicates_same_pair_for_ten_minutes() {
    let mut history = HashMap::new();
    let t0 = Instant::now();
    assert!(should_emit_restored_notice(&mut history, US1, US2, t0));
    // 同一组 (drifted, target) 在 10 分钟内静默
    assert!(!should_emit_restored_notice(
        &mut history,
        US1,
        US2,
        t0 + Duration::from_secs(599)
    ));
    // 不同漂移节点或不同锁定节点不受影响
    assert!(should_emit_restored_notice(
        &mut history,
        "🇯🇵 Japan 01",
        US2,
        t0 + Duration::from_secs(10)
    ));
    // 满 10 分钟后允许再次弹出
    assert!(should_emit_restored_notice(
        &mut history,
        US1,
        US2,
        t0 + Duration::from_secs(600)
    ));
}

#[test]
fn f8_failed_probe_cooldown_prevents_repeated_dead_node_probing() {
    let mut history = HashMap::new();
    let t0 = Instant::now();
    assert!(!is_probe_in_failure_cooldown(&mut history, US2, US1, t0));
    record_probe_failure(&mut history, US2, US1, t0);
    assert!(is_probe_in_failure_cooldown(
        &mut history,
        US2,
        US1,
        t0 + Duration::from_secs(59)
    ));
    assert!(!is_probe_in_failure_cooldown(
        &mut history,
        US2,
        US1,
        t0 + Duration::from_secs(60)
    ));
}

#[test]
fn p2_adopted_new_lock_resolves_immediately_while_failed_save_keeps_old_lock_unmatched() {
    use crate::config::AppConfig;
    use crate::state::{CheckPart, CheckStatus, PreflightItem, PreflightReport};
    use crate::telemetry::incidents::is_tag_resolved_in_report;
    use std::sync::RwLock;

    let mk_item = |id: &str| PreflightItem {
        id: id.into(),
        part: CheckPart::Must,
        cat: "proxy".into(),
        icon: "node".into(),
        mode: "auto".into(),
        title: id.into(),
        status: CheckStatus::Ok,
        summary: String::new(),
        evidence: String::new(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };
    let ok_rep = PreflightReport {
        checked_at: "2026-12-13T13:00:00Z".into(),
        stage: "fix_recheck".into(),
        items: vec![mk_item("node_group"), mk_item("node_geo")],
    };

    // 初始锁定在旧节点 US1，修复主动切换到新健康节点 US2
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let cfg_lock = RwLock::new(AppConfig {
        locked_node_for_ip: Some(US1.to_string()),
        ..AppConfig::default()
    });

    // 对照 1：若读取修复前旧 cfg (locked=US1)，当前节点 US2 会失配返回 false
    let stale_cfg = cfg_lock.read().unwrap().clone();
    assert!(!is_tag_resolved_in_report(
        "node_lock",
        &ok_rep,
        stale_cfg.locked_node_for_ip.as_deref(),
        US2
    ));

    // 对照 2：采纳新节点并原子落盘成功 -> 读取最新 state.config (locked=US2)，当场匹配恢复返回 true！
    crate::config::tx::mutate_config_and_save(&cfg_lock, &cfg_path, "test_adopt", |c| {
        c.locked_node_for_ip = Some(US2.to_string());
        (true, ())
    })
    .expect("adopt save ok");
    let latest_cfg = cfg_lock.read().unwrap().clone();
    assert!(is_tag_resolved_in_report(
        "node_lock",
        &ok_rep,
        latest_cfg.locked_node_for_ip.as_deref(),
        US2
    ));

    // 对照 3：若写盘失败（目标路径指向已存在目录导致原子替换失败）-> 内存回滚保留 US2，不会错误变成未持久化节点 US3
    let bad_dir_as_file = dir.path().join("not_a_file_dir");
    std::fs::create_dir_all(&bad_dir_as_file).unwrap();
    const US3: &str = "🇺🇸 UnitedStates 03";
    assert!(
        crate::config::tx::mutate_config_and_save(&cfg_lock, &bad_dir_as_file, "test_fail", |c| {
            c.locked_node_for_ip = Some(US3.to_string());
            (true, ())
        })
        .is_err()
    );
    let rolled_back_cfg = cfg_lock.read().unwrap().clone();
    assert_eq!(rolled_back_cfg.locked_node_for_ip.as_deref(), Some(US2));
    assert!(!is_tag_resolved_in_report(
        "node_lock",
        &ok_rep,
        rolled_back_cfg.locked_node_for_ip.as_deref(),
        US3
    ));
}
