use super::*;

fn group(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

const US1: &str = "🇺🇸 UnitedStates 01";
const US2: &str = "🇺🇸 UnitedStates 02";
/// 串行化接触全局 `LAST_INTENTIONAL_NODE_SWITCH` / `FIX_TX_NODE_SWITCH` 的单测，消除并行竞态
static GLOBAL_SLOT_TEST_LOCK: Mutex<()> = Mutex::new(());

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
    let _serial = GLOBAL_SLOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let _serial = GLOBAL_SLOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    {
        let _tx = begin_fix_node_switch_tx();
        assert!(FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst));
        assert_eq!(current_fix_tx_switched_node(), None);
        record_intentional_node_switch(US2);
        assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US2));
        clear_intentional_node_switch_if(US2);
        assert_eq!(current_fix_tx_switched_node(), None);
        assert!(!is_recent_intentional_node_switch(US2));
        record_intentional_node_switch(US1);
        assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US1));
    }
    // Drop 自动清理事务状态与热重载激活标志
    assert_eq!(current_fix_tx_switched_node(), None);
    assert!(!FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst));

    // P1-1：模拟 node_geo 单项修复（grant_reload_grace = false），顺序验证不与上方测试并发竞争：
    // 保留超 15s 事务切节点追踪，同时绝不拉起热重载宽限激活标志
    {
        let _guard = begin_fix_node_switch_tx_with_reload_grace(false);
        assert!(!FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst));
        record_intentional_node_switch(US2);
        assert_eq!(current_fix_tx_switched_node().as_deref(), Some(US2));
    }
    assert_eq!(current_fix_tx_switched_node(), None);
    assert!(!FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst));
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

#[test]
fn nd02_internal_reload_window_covers_tx_and_grace_then_closes() {
    // 修复事务进行中：无论距上次事务结束多久，一律豁免（Script.js 写入 + Clash 热重载抖动）
    assert!(internal_reload_window_open(true, None, Duration::from_secs(10)));
    assert!(internal_reload_window_open(true, Some(Duration::from_secs(3600)), Duration::from_secs(10)));
    // 事务刚结束：宽限期内（含边界）仍豁免，覆盖 1s 雷达采样滞后
    assert!(internal_reload_window_open(false, Some(Duration::from_millis(800)), Duration::from_secs(10)));
    assert!(internal_reload_window_open(false, Some(Duration::from_secs(10)), Duration::from_secs(10)));
    // 宽限结束后必须恢复 ND-02 监测；从未发生过事务也不得豁免（外部偷换仍须拦截）
    assert!(!internal_reload_window_open(false, Some(Duration::from_secs(11)), Duration::from_secs(10)));
    assert!(!internal_reload_window_open(false, None, Duration::from_secs(10)));
}

#[test]
fn p1_fix_item_triggers_clash_reload_strictly_matches_reload_whitelist() {
    // 正例：真正改写 Script.js 或触发 Clash 热重载/重启的 4 项必须开启热重载宽限
    for id in ["node_group", "node_tun", "node_dns", "node_proxy"] {
        assert!(fix_item_triggers_clash_reload(id), "{id} 应触发 Clash 重载宽限");
    }
    // 负例：非 Clash 重载项（环境变量、自启、防火墙、系统定位/IPv6、单纯切换节点/校准等）绝不得开启 10s 宽限
    for id in [
        "node_geo",
        "opt_exit_geo",
        "sys_env",
        "env_clean",
        "startup_audit",
        "opt_boot",
        "opt_fw",
        "opt_ntp",
        "opt_webrtc",
        "opt_tz",
        "opt_browser_ext",
        "sys_ipv6",
        "sys_location",
        "claude_tel",
        "claude_endpoint",
        "claude_ban",
        "claude_acct",
        "",
    ] {
        assert!(!fix_item_triggers_clash_reload(id), "{id} 不得开启 Clash 热重载宽限");
    }
}

#[test]
fn p1_nd02_grace_recheck_prevents_permanent_blindness_and_clears_on_recovery_or_intentional() {
    const JP1: &str = "🇯🇵 Japan 01";
    const SG1: &str = "🇸🇬 Singapore 01";

    // 1. 宽限期内首次偏离 US1 -> JP1，登记 orig=US1；宽限期内二次抖动 JP1 -> SG1 绝不覆写已登记的 orig=US1
    let mut pending: Option<String> = None;
    record_pending_nd02_recheck(&mut pending, US1);
    record_pending_nd02_recheck(&mut pending, JP1);
    assert_eq!(pending.as_deref(), Some(US1));

    // 宽限期仍开启时：不清空、不提前触发
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending, true, SG1, true, false, false),
        GraceRecheckOutcome::Noop
    );
    assert_eq!(pending.as_deref(), Some(US1));

    // 代理离线或当前节点为空时：暂不清空，待恢复在线再复核
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending, false, SG1, false, false, false),
        GraceRecheckOutcome::Noop
    );
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending, true, "", false, false, false),
        GraceRecheckOutcome::Noop
    );
    assert_eq!(pending.as_deref(), Some(US1));

    // 宽限期满后仍停在异常节点 SG1（未切回、非主动切换、非禁区）：清空并强制触发 ND-02 复核（orig=US1）
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending, true, SG1, false, false, false),
        GraceRecheckOutcome::TriggerRecheck { orig_node: US1.to_string() }
    );
    assert_eq!(pending, None);
    // 复核动作对应 cross-country 必须触发热熔断
    assert!(matches!(
        evaluate_unexpected_runtime_node_switch(US1, SG1, 2, false, false, true, false, false),
        UnexpectedNodeSwitchAction::HotKillSwitch(_)
    ));

    // 2. 宽限期满时已切回原节点 US1 -> 安全清空，不误报
    let mut pending_recovered: Option<String> = None;
    record_pending_nd02_recheck(&mut pending_recovered, US1);
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending_recovered, true, US1, false, false, false),
        GraceRecheckOutcome::Clear
    );
    assert_eq!(pending_recovered, None);

    // 3. 宽限期满时属于本工具主动切换（intentional=true）-> 安全清空，不误报
    let mut pending_intentional: Option<String> = None;
    record_pending_nd02_recheck(&mut pending_intentional, US1);
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending_intentional, true, JP1, false, true, false),
        GraceRecheckOutcome::Clear
    );
    assert_eq!(pending_intentional, None);

    // 4. 宽限期内 Clash 重启短暂离线（prev_sig=""）再上线偏离至 JP1（含 800ms 瞬断自愈重算）：经 last_known_online_node 找回原节点 US1，绝不洗白漏判
    let recovered_prev = resolve_nd02_prev_node("", Some(US1));
    assert_eq!(recovered_prev, US1);
    assert!(has_node_changed_for_nd02(&recovered_prev, JP1));
    assert!(!has_node_changed_for_nd02(&recovered_prev, US1));
    assert!(!has_node_changed_for_nd02("", JP1));
    let mut pending_after_restart: Option<String> = None;
    record_pending_nd02_recheck(&mut pending_after_restart, &recovered_prev);
    assert_eq!(pending_after_restart.as_deref(), Some(US1));
    assert_eq!(
        evaluate_pending_nd02_grace_recheck(&mut pending_after_restart, true, JP1, false, false, false),
        GraceRecheckOutcome::TriggerRecheck { orig_node: US1.to_string() }
    );
}

#[test]
fn intentional_switch_covers_fix_tx_and_grace_recheck() {
    let s = Duration::from_secs;
    assert!(is_intentional_switch_within_window(s(14), false, None) && !is_intentional_switch_within_window(s(16), false, None));
    assert!(is_intentional_switch_within_window(s(35), true, None) && is_intentional_switch_within_window(s(35), false, Some(s(11))));
    assert!(!is_intentional_switch_within_window(s(90), false, Some(s(5))) && !is_intentional_switch_within_window(s(35), false, Some(s(30))));
}

#[test]
fn node_geo_switch_tx_tracks_active_without_widening_reload_grace() {
    let _serial = GLOBAL_SLOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_temporary_fallback_restore_if("fallback-probe");
    let prev_rl = FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst);
    let guard = begin_fix_node_switch_tx_with_reload_grace(false);
    assert!(FIX_SWITCH_TX_ACTIVE.load(Ordering::SeqCst) >= 1);
    assert_eq!(FIX_RELOAD_TX_ACTIVE.load(Ordering::SeqCst), prev_rl);
    drop(guard);
    assert_eq!(FIX_SWITCH_TX_ACTIVE.load(Ordering::SeqCst), 0);
    assert!(fix_switch_tx_end_slot().lock().unwrap().is_some());
}

#[test]
fn unsafe_terminal_nodes_including_pass_are_not_adoptable() {
    for bad in ["", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "香港 01"] {
        assert!(!is_adoptable_node(bad), "不应采纳不安全终端节点: {bad}");
    }
    assert!(is_adoptable_node("US-Native-01"));
}

/// B2：深测/DNS 重载失败后回退原节点，仅登记临时恢复豁免（豁免告警与宽限，绝不置主动切换标志、绝不改写锁定值）
#[test]
fn b2_temporary_fallback_restore_exempts_alert_without_adopting_lock() {
    let _serial = GLOBAL_SLOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_intentional_node_switch_if(US1);
    clear_intentional_node_switch_if(US2);
    clear_temporary_fallback_restore_if(US1);

    // 模拟在修复事务内尝试切回锁定节点 US2 失败，随后临时回退到原节点 US1
    let _tx = begin_fix_node_switch_tx_with_reload_grace(false);
    record_intentional_node_switch(US2);
    clear_intentional_node_switch_if(US2);
    record_temporary_fallback_restore(US1);

    // 1. 临时恢复豁免告警与漂移窗口
    assert!(is_recent_temporary_fallback_restore(US1));
    assert!(is_recent_alert_exempt_node_switch(US1));
    assert!(is_any_recent_intentional_node_switch());
    assert!(is_internal_reload_exempt());

    // 2. 绝不标记为主动切换，也绝不进入修复事务切换槽
    assert!(
        !is_recent_intentional_node_switch(US1),
        "临时恢复绝不得被视为用户主动切换"
    );
    assert_eq!(
        current_fix_tx_switched_node(),
        None,
        "临时恢复绝不得写入 FIX_TX_NODE_SWITCH"
    );

    // 3. 对账决策必须保持恢复锁定节点 US2，绝不采纳临时回退节点 US1 改锁
    let all = group(&[US1, US2]);
    assert_eq!(
        decide_node_lock(
            Some(US2),
            US1,
            &all,
            is_recent_intentional_node_switch(US1),
            false,
        ),
        NodeLockDecision::RestoreLocked(US2.to_string())
    );

    clear_temporary_fallback_restore_if(US1);
    assert!(!is_recent_temporary_fallback_restore(US1));
}
