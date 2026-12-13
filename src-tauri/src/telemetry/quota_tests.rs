use super::*;

#[test]
fn preflight_latency_tracker_computes_p50_p95_clamps_and_resets_across_utc_day() {
    assert_eq!(compute_percentile_ms(&[], 50), 0);
    assert_eq!(compute_percentile_ms(&[1234], 50), 1234);
    assert_eq!(compute_percentile_ms(&[1234], 95), 1234);

    let mut tracker = PreflightLatencyTracker::default();
    for i in 1..=20u64 {
        tracker.record_sample("2026-12-10", i * 100);
    }
    let snap = tracker.snapshot();
    assert_eq!(snap.sample_count, 20);
    assert_eq!(snap.p50_ms, 1000);
    assert_eq!(snap.p95_ms, 1900);

    let payload = build_heartbeat_payload_with_metrics(
        "750339fc",
        "tick",
        ActivityMinutesSnapshot {
            guard_minutes: 60,
            claude_minutes: 30,
            web_minutes: 10,
            desktop_minutes: 20,
            cli_minutes: 5,
        },
        snap,
    );
    assert_eq!(payload["preflight_p50_ms"], 1000);
    assert_eq!(payload["preflight_p95_ms"], 1900);
    assert_eq!(payload["guard_minutes"], 60);

    tracker.record_sample("2026-12-11", 9_999_999);
    let next_day = tracker.snapshot();
    assert_eq!(next_day.sample_count, 1);
    assert_eq!(next_day.p50_ms, PREFLIGHT_LATENCY_MAX_MS);
    assert_eq!(next_day.p95_ms, PREFLIGHT_LATENCY_MAX_MS);
}

#[test]
fn wake_preflight_window_tracker_counts_10m_and_closes_previous_window_early() {
    let mut tracker = WakePreflightWindowTracker::default();
    let t0 = std::time::Instant::now();
    tracker.record_preflight(t0);

    let (w1, prev1) = tracker.start_window(t0, "power_resume");
    assert!(prev1.is_none());
    tracker.record_preflight(t0 + Duration::from_secs(5));
    tracker.record_preflight(t0 + Duration::from_secs(599));
    tracker.record_preflight(t0 + Duration::from_secs(601));

    let (w2, early) = tracker.start_window(t0 + Duration::from_secs(120), "wall_jump");
    let early = early.expect("第二次唤醒应提前结算上一观测窗");
    assert_eq!(early.window_id, w1);
    assert_eq!(early.trigger, "power_resume");
    assert_eq!(early.preflight_count, 2);
    assert!(early.early_closed);

    assert!(tracker.finish_window(w1, t0 + Duration::from_secs(600)).is_none());

    tracker.record_preflight(t0 + Duration::from_secs(180));
    let done2 = tracker
        .finish_window(w2, t0 + Duration::from_secs(720))
        .expect("w2 应正常结算");
    assert_eq!(done2.window_id, w2);
    assert_eq!(done2.trigger, "wall_jump");
    assert_eq!(done2.preflight_count, 1);
    assert!(!done2.early_closed);
}

#[test]
fn wake_preblock_exit_telemetry_event_matches_l2_contract() {
    let ev = build_wake_preblock_exit_telemetry_event(&WakePreblockExitTelemetryParams {
        trigger_source: "net_shift",
        stage: "probe_204_timeout",
        window_ms: 15_012,
        flow_total_ms: 20_120,
        setup_firewall_ms: 5_049,
        recovered: false,
        released: true,
        killswitch_triggered: false,
        killed_processes: 0,
        claude_procs: 20,
        net_shift_only: true,
        clash_port: 7897,
        region_code: "US",
        utc_hour_key: "2026120916",
    });
    assert_eq!(ev["category"], "tool_diag");
    assert_eq!(ev["event_type"], "wake_preblock_exit");
    assert_eq!(ev["level"], "warn");
    assert_eq!(ev["tag"], "wake_guard");
    assert_eq!(
        ev["client_event_id"],
        "wake_exit:net_shift:probe_204_timeout:warn:2026120916"
    );
    assert_eq!(ev["env"]["windowMs"], 15_012);
    assert_eq!(ev["env"]["killswitchTriggered"], false);
    assert_eq!(ev["env"]["killedProcesses"], 0);

    let ev_ks = build_wake_preblock_exit_telemetry_event(&WakePreblockExitTelemetryParams {
        trigger_source: "power_resume",
        stage: "mihomo_offline",
        window_ms: 15_003,
        flow_total_ms: 22_000,
        setup_firewall_ms: 4_100,
        recovered: false,
        released: true,
        killswitch_triggered: true,
        killed_processes: 20,
        claude_procs: 20,
        net_shift_only: false,
        clash_port: 7897,
        region_code: "US",
        utc_hour_key: "2026120916",
    });
    assert_eq!(ev_ks["level"], "error");
    assert_eq!(ev_ks["env"]["killswitchTriggered"], true);
    assert_eq!(ev_ks["env"]["killedProcesses"], 20);
    assert_eq!(
        ev_ks["client_event_id"],
        "wake_exit:power_resume:mihomo_offline:ks:2026120916"
    );
}

#[test]
fn diag02_independent_resolve_quota_succeeds_even_when_failure_quota_is_exhausted() {
    let mut store = TelemetryDedupStore::default();
    let today = "20261213";
    let now_unix = 1_797_160_000i64;

    // 1. 先打满当日全部失败配额（10 条事件 / 3 批请求）
    for b in 0..3 {
        let mut batch = Vec::new();
        let count = if b < 2 { 4 } else { 2 };
        for i in 0..count {
            batch.push(json!({
                "category": "tool_diag",
                "event_type": "fix_item_failed",
                "client_event_id": format!("fail:{b}:{i}"),
            }));
        }
        let filtered = filter_events_with_quota(&mut store, batch, today, now_unix);
        commit_reported_events(&mut store, &filtered, today, now_unix);
    }
    assert_eq!(store.daily_events, DAILY_MAX_EVENTS);
    assert_eq!(store.daily_batches, DAILY_MAX_BATCHES);

    // 2. 此时新的普通故障事件必须被配额拦截（返回空）
    let extra_fail = vec![json!({
        "category": "tool_diag",
        "event_type": "fix_item_failed",
        "client_event_id": "fail:overflow",
    })];
    assert!(filter_events_with_quota(&mut store, extra_fail, today, now_unix).is_empty());

    // 3. 但 fix_incident_resolved 恢复回执走独立恢复配额（10 条 / 5 批），必须照常放行并提交！
    let resolve_ev = json!({
        "category": "tool_diag",
        "event_type": "fix_incident_resolved",
        "tag": "node_dns",
        "client_event_id": "resolved:inc:node_dns:1797150000",
    });
    let selected =
        filter_events_with_quota(&mut store, vec![resolve_ev.clone()], today, now_unix);
    assert_eq!(selected.len(), 1);
    commit_reported_events(&mut store, &selected, today, now_unix);
    assert_eq!(store.daily_resolve_events, 1);
    assert_eq!(store.daily_resolve_batches, 1);
    assert_eq!(store.daily_events, DAILY_MAX_EVENTS);
    assert_eq!(store.daily_batches, DAILY_MAX_BATCHES);

    // 4. 同一恢复回执再次提交时被 reported 去重表幂等拦截
    assert!(filter_events_with_quota(&mut store, vec![resolve_ev], today, now_unix).is_empty());
}


#[test]
fn heartbeat_only_triggers_when_preflight_must_all_passed_and_not_sent() {
    assert!(should_trigger_preflight_heartbeat(true, false, false, 12, 12));
    assert!(!should_trigger_preflight_heartbeat(true, false, false, 11, 12));
    assert!(!should_trigger_preflight_heartbeat(true, false, false, 0, 0));
    assert!(!should_trigger_preflight_heartbeat(false, false, false, 12, 12));
    assert!(!should_trigger_preflight_heartbeat(true, true, false, 12, 12));
    assert!(!should_trigger_preflight_heartbeat(true, false, true, 12, 12));
}

#[test]
fn feedback_tool_errors_filter_excludes_node_probe_warn_but_keeps_real_warn_and_error() {
    let probe_warn = r#"{"ts":"2026-12-01T08:04:49-07:00","level":"WARN","module":"node_probe","event":"log","message":"节点探测失败"}"#;
    let probe_error = r#"{"ts":"2026-12-01T08:04:49-07:00","level":"ERROR","module":"node_probe","event":"log","message":"严重探测异常"}"#;
    let updater_warn = r#"{"ts":"2026-12-01T08:04:49-07:00","level":"WARN","module":"updater","event":"log","message":"检查更新失败"}"#;
    let ks_error = r#"{"ts":"2026-12-01T08:04:49-07:00","level":"ERROR","module":"killswitch","event":"log","message":"热熔断触发"}"#;
    let info_line = r#"{"ts":"2026-12-01T08:04:49-07:00","level":"INFO","module":"preflight","event":"log","message":"19 项通过"}"#;

    assert!(!is_actionable_tool_error_log(probe_warn));
    assert!(is_actionable_tool_error_log(probe_error));
    assert!(is_actionable_tool_error_log(updater_warn));
    assert!(is_actionable_tool_error_log(ks_error));
    assert!(!is_actionable_tool_error_log(info_line));
}

#[test]
fn feedback_submit_cooldown_blocks_within_window_and_allows_after_expiry() {
    let base = 1_796_250_000i64;
    assert_eq!(check_feedback_cooldown(None, base), None);
    assert_eq!(check_feedback_cooldown(Some(base), base), Some(60));
    assert_eq!(check_feedback_cooldown(Some(base), base + 18), Some(42));
    assert_eq!(check_feedback_cooldown(Some(base), base + 59), Some(1));
    assert_eq!(check_feedback_cooldown(Some(base), base + 60), None);
    assert_eq!(check_feedback_cooldown(Some(base), base + 120), None);
}

#[test]
fn redact_proxy_node_name_masks_private_vps_label_with_region_hash() {
    let log_line = "node_switch: 当前节点 MyPrivateVPS-LA-Dedicated-01 发生出口抖动";
    let masked = redact_proxy_node_name_in_telemetry(
        log_line,
        "MyPrivateVPS-LA-Dedicated-01",
        "US",
    );
    assert!(!masked.contains("MyPrivateVPS-LA-Dedicated-01"));
    assert!(masked.contains("[NODE:US#"));
    assert_eq!(
        redact_proxy_node_name_in_telemetry("target DIRECT ok", "DIRECT", "US"),
        "target DIRECT ok"
    );
}

#[test]
fn fix_failed_telemetry_signature_prioritizes_recheck_summary_and_sanitizes() {
    let action_msg = "已禁用 Windows 物理网卡 ms_tcpip6 绑定与 Teredo/6to4/ISATAP 隧道，并写入 DisabledComponents=0x21（可随时在「系统设置 → 清理恢复」一键撤回）。";
    let failed_summary = "[FD_ERR_4649] 检测到 Windows Teredo IPv6 隧道仍处于活跃状态，可能绕过物理网卡禁用发生 IPv6 旁路泄漏";

    let sig = build_fix_failed_telemetry_signature(Some(failed_summary), action_msg);
    assert!(sig.starts_with("复测未通过: [FD_ERR_4649] 检测到 Windows Teredo IPv6 隧道仍处于活跃状态"));
    assert!(sig.contains("| 动作: 已禁用 Windows 物理网卡"));
    assert!(sig.chars().count() <= 180);

    let fallback = build_fix_failed_telemetry_signature(
        None,
        "执行失败: C:\\Users\\alice\\AppData\\Local\\test.log",
    );
    assert!(!fallback.contains("alice"));
    assert!(fallback.contains("执行失败:"));

    assert_eq!(
        build_fix_failed_telemetry_signature(Some("   "), ""),
        "复测未通过（无摘要）"
    );
}

#[test]
fn p2_same_second_resolution_and_new_failure_never_collide_in_dedup_store() {
    let today = "20261213";
    let t_same = 1_797_160_000i64;
    let mut store = TelemetryDedupStore::default();
    let mut ledger = incidents::PendingIncidentLedger::default();

    // 1. 在 t_same 秒送达事故 A (cid = pf_persist:node_dns:h1)
    let fail_a = json!({
        "category": "tool_diag",
        "event_type": "preflight_must_persistent_fail",
        "tag": "node_dns",
        "client_event_id": "pf_persist:node_dns:h1",
    });
    let batch1 = filter_events_with_quota(&mut store, vec![fail_a], today, t_same);
    assert_eq!(batch1.len(), 1);
    commit_reported_events(&mut store, &batch1, today, t_same);
    incidents::sync_ledger_entries_after_batch_2xx(&mut ledger, &batch1, "0.5.8", t_same);

    // 2. 仍在同一秒 t_same 内，A 被观测到恢复冻结回执
    let (_, res_a_list) = incidents::evaluate_resolutions_in_ledger_with(
        &mut ledger,
        |t| t == "node_dns",
        incidents::ResolutionTriggerSource::BackgroundPreflight,
        "0.5.8",
        t_same,
    );
    assert_eq!(res_a_list.len(), 1);

    // 3. 仍在同一秒 t_same 内，新故障 B (cid = pf_persist:node_dns:h2) 与 A 的恢复回执同批送达（测两种顺序）
    let fail_b = json!({
        "category": "tool_diag",
        "event_type": "preflight_must_persistent_fail",
        "tag": "node_dns",
        "client_event_id": "pf_persist:node_dns:h2",
    });
    let batch2 = filter_events_with_quota(
        &mut store,
        vec![res_a_list[0].clone(), fail_b],
        today,
        t_same,
    );
    assert_eq!(batch2.len(), 2);
    commit_reported_events(&mut store, &batch2, today, t_same);
    incidents::sync_ledger_entries_after_batch_2xx(&mut ledger, &batch2, "0.5.8", t_same);
    assert_eq!(ledger.entries.len(), 1);

    // 4. B 随后恢复产出回执：经过 filter_events_with_quota 时绝不可与已去重的 A 回执发生 ID 碰撞丢失！
    let (_, res_b_list) = incidents::evaluate_resolutions_in_ledger_with(
        &mut ledger,
        |t| t == "node_dns",
        incidents::ResolutionTriggerSource::ManualPreflight,
        "0.5.8",
        t_same + 5,
    );
    assert_eq!(res_b_list.len(), 1);
    assert_ne!(
        res_b_list[0]["client_event_id"],
        res_a_list[0]["client_event_id"]
    );
    let batch3 = filter_events_with_quota(&mut store, res_b_list, today, t_same + 5);
    assert_eq!(
        batch3.len(),
        1,
        "同秒销账后新登记的事故 B 恢复回执必须顺利通过去重筛选器，不得被误判为重复事件丢弃"
    );
}
