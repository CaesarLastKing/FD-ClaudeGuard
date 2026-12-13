use super::*;
use crate::state::{CheckPart, PreflightItem};
use tempfile::tempdir;

fn make_report_with_status(tag: &str, status: CheckStatus) -> PreflightReport {
    PreflightReport {
        checked_at: "2026-12-13T10:30:00Z".into(),
        stage: "preflight".into(),
        items: vec![PreflightItem {
            id: tag.into(),
            part: CheckPart::Must,
            cat: "network".into(),
            icon: "dns".into(),
            mode: "auto".into(),
            title: tag.into(),
            status,
            summary: String::new(),
            evidence: String::new(),
            guide: String::new(),
            fix_label: None,
            is_kill_item: false,
            is_failover: false,
        }],
    }
}

#[test]
fn diag02_version_upgrade_and_auto_fix_resolution_lifecycle_with_offline_retry() {
    let dir = tempdir().unwrap();
    let ledger_path = dir.path().join("pending-incidents.json");
    let mut ledger = load_ledger_from(&ledger_path);
    let t0 = 1_797_150_000i64;

    // 1. v0.5.7 连续两次上报 node_dns 失败：创建唯一 incident 并累加 attempts = 2
    let fail_ev1 = json!({
        "category": "tool_diag",
        "event_type": "fix_item_failed",
        "tag": "node_dns",
        "client_event_id": "fix:node_dns:202612131000",
    });
    let fail_ev2 = json!({
        "category": "tool_diag",
        "event_type": "one_click_fix_auto_failed",
        "tag": "node_dns",
        "client_event_id": "oneclick:node_dns:202612131005",
    });
    assert!(register_reported_failures_in_ledger(
        &mut ledger,
        &[fail_ev1],
        "0.5.7",
        t0
    ));
    assert!(register_reported_failures_in_ledger(
        &mut ledger,
        &[fail_ev2],
        "0.5.7",
        t0 + 300
    ));
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(ledger.entries[0].attempts, 2);
    assert_eq!(ledger.entries[0].first_failed_version, "0.5.7");
    assert_eq!(ledger.entries[0].last_failed_version, "0.5.7");
    save_ledger_to(&ledger_path, &ledger);

    // 2. 用户升级至 v0.5.8 后首次启动预检 node_dns 变为 Ok → 必须精确归因为 version_upgrade！
    let mut reloaded = load_ledger_from(&ledger_path);
    let ok_report = make_report_with_status("node_dns", CheckStatus::Ok);
    let (dirty, resolved_events) = evaluate_resolutions_in_ledger_with(
        &mut reloaded,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::BackgroundPreflight,
        "0.5.8",
        t0 + 900,
    );
    assert!(dirty);
    assert_eq!(resolved_events.len(), 1);
    let rev = &resolved_events[0];
    assert_eq!(rev["event_type"], "fix_incident_resolved");
    assert_eq!(rev["tag"], "node_dns");
    assert_eq!(rev["env"]["resolvedBy"], "version_upgrade");
    assert_eq!(rev["env"]["firstFailedVersion"], "0.5.7");
    assert_eq!(rev["env"]["lastFailedVersion"], "0.5.7");
    assert_eq!(rev["env"]["resolvedVersion"], "0.5.8");
    assert_eq!(rev["env"]["attempts"], 2);
    assert_eq!(rev["env"]["elapsedSecs"], 900);
    assert_eq!(rev["env"]["resolvedAtUnix"], t0 + 900);
    assert!(
        rev["client_event_id"]
            .as_str()
            .unwrap()
            .starts_with(&format!("resolved:inc:node_dns:{t0}:"))
    );
    save_ledger_to(&ledger_path, &reloaded);

    // 3. 模拟断网未收到 HTTP 2xx：条目保留在账本中，下次预检产出完全相同的幂等 client_event_id 供补传
    let mut offline_retry = load_ledger_from(&ledger_path);
    let (dirty_retry, retry_events) = evaluate_resolutions_in_ledger_with(
        &mut offline_retry,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::ManualPreflight,
        "0.5.8",
        t0 + 1200,
    );
    assert!(!dirty_retry, "已冻结恢复快照在重试期间严禁被改写漂移");
    assert_eq!(retry_events.len(), 1);
    assert_eq!(retry_events[0]["client_event_id"], rev["client_event_id"]);
    assert_eq!(retry_events[0]["env"]["elapsedSecs"], 900);
    assert_eq!(retry_events[0]["env"]["resolvedAtUnix"], t0 + 900);

    // 4. 收到 HTTP 2xx 后从账本移除
    assert!(remove_delivered_resolutions_from_ledger(
        &mut offline_retry,
        &retry_events
    ));
    assert!(offline_retry.entries.is_empty());
}

#[test]
fn diag02_distinguishes_all_five_resolved_by_sources_semver_direction_and_prunes_7d_or_cap_20() {
    assert_eq!(
        determine_resolved_by(ResolutionTriggerSource::ManualPreflight, "0.5.7", "0.5.8"),
        "version_upgrade"
    );
    assert_eq!(
        determine_resolved_by(
            ResolutionTriggerSource::BackgroundPreflight,
            "0.5.7",
            "0.5.8"
        ),
        "version_upgrade"
    );
    assert_eq!(
        determine_resolved_by(ResolutionTriggerSource::ManualPreflight, "0.5.8", "0.5.8"),
        "manual_preflight"
    );
    assert_eq!(
        determine_resolved_by(
            ResolutionTriggerSource::BackgroundPreflight,
            "0.5.8",
            "0.5.8"
        ),
        "background_preflight"
    );
    // P2 回归：版本回退（0.5.8 -> 0.5.7）严禁误标为 version_upgrade
    assert_eq!(
        determine_resolved_by(ResolutionTriggerSource::ManualPreflight, "0.5.8", "0.5.7"),
        "manual_preflight"
    );
    assert_eq!(
        determine_resolved_by(
            ResolutionTriggerSource::BackgroundPreflight,
            "0.5.8",
            "0.5.7"
        ),
        "background_preflight"
    );
    assert!(is_strict_semver_upgrade("v0.5.8-rc.1", "0.5.8"));
    assert!(!is_strict_semver_upgrade("0.5.8", "0.5.8-rc.1"));
    assert_eq!(
        determine_resolved_by(ResolutionTriggerSource::AutoFix, "0.5.7", "0.5.8"),
        "auto_fix"
    );
    assert_eq!(
        determine_resolved_by(ResolutionTriggerSource::OneClickFix, "0.5.8", "0.5.8"),
        "one_click_fix"
    );

    let mut ledger = PendingIncidentLedger::default();
    let base_ts = 1_800_000_000i64;
    // 插入 1 条超过 7 天的过期记录 + 22 条未过期记录（验证 7d 淘汰与 20 条上限裁剪）
    ledger.entries.push(PendingIncidentEntry {
        incident_id: "inc:expired:1".into(),
        tag: "node_dns".into(),
        failed_client_event_id: "c0".into(),
        failed_client_event_ids: vec!["c0".into()],
        failed_event_type: "fix_item_failed".into(),
        first_failed_at_unix: base_ts - 8 * 86_400,
        last_failed_at_unix: base_ts - 8 * 86_400,
        first_failed_version: "0.5.6".into(),
        last_failed_version: "0.5.6".into(),
        attempts: 1,
        resolved_pending: None,
    });
    for i in 0..22 {
        ledger.entries.push(PendingIncidentEntry {
            incident_id: format!("inc:tag_{i}:{i}"),
            tag: format!("tag_{i}"),
            failed_client_event_id: format!("cid_{i}"),
            failed_client_event_ids: vec![format!("cid_{i}")],
            failed_event_type: "fix_item_failed".into(),
            first_failed_at_unix: base_ts - 100 + i,
            last_failed_at_unix: base_ts - 100 + i,
            first_failed_version: "0.5.8".into(),
            last_failed_version: "0.5.8".into(),
            attempts: 1,
            resolved_pending: None,
        });
    }
    assert!(prune_expired_and_cap(&mut ledger, base_ts));
    assert_eq!(ledger.entries.len(), MAX_PENDING_INCIDENTS);
    assert!(!ledger.entries.iter().any(|e| e.incident_id == "inc:expired:1"));
}


#[test]
fn p1_4_node_lock_resolution_requires_current_node_aligned_with_locked_node() {
    let mk_item = |id: &str, status: CheckStatus| crate::state::PreflightItem {
        id: id.into(),
        part: crate::state::CheckPart::Must,
        cat: "proxy".into(),
        icon: "node".into(),
        mode: "auto".into(),
        title: id.into(),
        status,
        summary: String::new(),
        evidence: String::new(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };
    let rep_ok = PreflightReport {
        checked_at: "2026-12-13T10:10:00Z".into(),
        stage: "preflight".into(),
        items: vec![
            mk_item("node_group", CheckStatus::Ok),
            mk_item("node_geo", CheckStatus::Ok),
        ],
    };
    // 漂移在另一节点 US-01（未回到锁定的 US-02）跑预检：不得误判 node_lock 事故已恢复
    assert!(!is_tag_resolved_in_report(
        "node_lock",
        &rep_ok,
        Some("🇺🇸 US-02"),
        "🇺🇸 US-01"
    ));
    // 当前节点已切回 US-02 且预检通过：准确判定已恢复
    assert!(is_tag_resolved_in_report(
        "node_lock",
        &rep_ok,
        Some("🇺🇸 US-02"),
        "🇺🇸 US-02"
    ));
}

#[test]
fn p1_coexistence_of_pending_resolution_and_new_same_tag_failure_across_all_batch_combinations() {
    let mk_fail = |cid: &str| {
        json!({
            "category": "tool_diag",
            "event_type": "preflight_must_persistent_fail",
            "tag": "node_dns",
            "client_event_id": cid,
        })
    };
    let ok_report = make_report_with_status("node_dns", CheckStatus::Ok);

    // 场景 1（对照组）：A 故障已送达 -> 先补传 A 恢复回执销账 -> 再单发同项 B -> 仅保留 B 未结
    let mut ctrl = PendingIncidentLedger::default();
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut ctrl,
        &[mk_fail("pf_persist:node_dns:h1")],
        "0.5.8",
        100
    ));
    let (_, a_res_ctrl) = evaluate_resolutions_in_ledger_with(
        &mut ctrl,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::BackgroundPreflight,
        "0.5.8",
        110,
    );
    assert_eq!(a_res_ctrl.len(), 1);
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut ctrl,
        &a_res_ctrl,
        "0.5.8",
        120
    ));
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut ctrl,
        &[mk_fail("pf_persist:node_dns:h2")],
        "0.5.8",
        3700
    ));
    assert_eq!(ctrl.entries.len(), 1);
    assert_eq!(ctrl.entries[0].failed_client_event_id, "pf_persist:node_dns:h2");
    assert!(ctrl.entries[0].resolved_pending.is_none());

    // 场景 2（P1 核心复现）：A 恢复待补传，t=3700 同项新故障 B 与 A 回执同批送达 2xx -> 必须仅保留 B 未结！
    let mut same_batch = PendingIncidentLedger::default();
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut same_batch,
        &[mk_fail("pf_persist:node_dns:h1")],
        "0.5.8",
        100
    ));
    let (_, a_res_evs) = evaluate_resolutions_in_ledger_with(
        &mut same_batch,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::BackgroundPreflight,
        "0.5.8",
        110,
    );
    assert_eq!(a_res_evs.len(), 1);
    // 场景 4（整批网络失败）：不调用 2xx 同步钩子，不确认任何事件，完整保留 A 待发回执
    assert_eq!(same_batch.entries.len(), 1);
    assert!(same_batch.entries[0].resolved_pending.is_some());

    // 随后网络恢复，[B 故障, A 回执] 同批收到 2xx
    let combined_2xx = vec![mk_fail("pf_persist:node_dns:h2"), a_res_evs[0].clone()];
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut same_batch,
        &combined_2xx,
        "0.5.8",
        3700
    ));
    assert_eq!(same_batch.entries.len(), 1, "A 销账后 B 必须留在账本中继续跟踪恢复");
    assert!(same_batch.entries[0]
        .incident_id
        .starts_with("inc:node_dns:3700:"));
    assert_eq!(
        same_batch.entries[0].failed_client_event_id,
        "pf_persist:node_dns:h2"
    );
    assert!(same_batch.entries[0].resolved_pending.is_none());

    // B 再次恢复时，生成的恢复回执必须且仅关联 B 的 incident_id 与 B 的 failed_client_event_id
    let b_inc_id = same_batch.entries[0].incident_id.clone();
    let (dirty_b, b_res_evs) = evaluate_resolutions_in_ledger_with(
        &mut same_batch,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::ManualPreflight,
        "0.5.8",
        3800,
    );
    assert!(dirty_b);
    assert_eq!(b_res_evs.len(), 1);
    assert_eq!(
        b_res_evs[0]["client_event_id"],
        format!("resolved:{b_inc_id}")
    );
    assert_eq!(b_res_evs[0]["env"]["resolvedAtUnix"], 3800);
    assert_eq!(
        b_res_evs[0]["env"]["failedClientEventId"],
        "pf_persist:node_dns:h2"
    );
    assert_eq!(b_res_evs[0]["env"]["resolvedBy"], "manual_preflight");

    // 场景 3（恢复额度耗尽，仅 B 故障单发 2xx）：必须同时保留 A 待发回执 + B 新未结故障！
    let mut quota_exhausted = PendingIncidentLedger::default();
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut quota_exhausted,
        &[mk_fail("pf_persist:node_dns:h1")],
        "0.5.8",
        100
    ));
    let _ = evaluate_resolutions_in_ledger_with(
        &mut quota_exhausted,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::BackgroundPreflight,
        "0.5.8",
        110,
    );
    // 恢复配额耗尽，filter_events_with_quota 仅放行 B 故障送达 2xx（且故意测同秒 t=100 ID 防碰撞）
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut quota_exhausted,
        &[mk_fail("pf_persist:node_dns:h2")],
        "0.5.8",
        100
    ));
    assert_eq!(quota_exhausted.entries.len(), 2);
    assert_ne!(
        quota_exhausted.entries[0].incident_id,
        quota_exhausted.entries[1].incident_id
    );
    assert_eq!(
        quota_exhausted
            .entries
            .iter()
            .filter(|e| e.resolved_pending.is_some())
            .count(),
        1
    );
    assert_eq!(
        quota_exhausted
            .entries
            .iter()
            .filter(|e| e.resolved_pending.is_none()
                && e.failed_client_event_id == "pf_persist:node_dns:h2")
            .count(),
        1
    );
}

#[test]
fn b3_multi_attempt_incident_tracks_all_failed_cids_and_isolates_new_recurrence() {
    let mut ledger = PendingIncidentLedger::default();
    let t0 = 1_799_000_000i64;
    let mk_fail = |etype: &str, cid: &str| {
        json!({
            "category": "tool_diag",
            "event_type": etype,
            "tag": "node_dns",
            "client_event_id": cid,
        })
    };

    // 1. 同一未结事故先后上报 cid_1 (t=0) 与 cid_2 (t=300)
    assert!(register_reported_failures_in_ledger(
        &mut ledger,
        &[mk_fail("fix_item_failed", "cid_1")],
        "0.5.7",
        t0,
    ));
    assert!(register_reported_failures_in_ledger(
        &mut ledger,
        &[mk_fail("one_click_fix_auto_failed", "cid_2")],
        "0.5.7",
        t0 + 300,
    ));
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(ledger.entries[0].attempts, 2);
    assert_eq!(ledger.entries[0].first_failed_at_unix, t0);
    assert_eq!(ledger.entries[0].last_failed_at_unix, t0 + 300);
    assert_eq!(ledger.entries[0].failed_client_event_id, "cid_2");
    assert_eq!(
        ledger.entries[0].failed_client_event_ids,
        vec!["cid_1".to_string(), "cid_2".to_string()]
    );

    // 2. t=600 恢复为 Ok：产出的 fix_incident_resolved 必须完整携带 ["cid_1", "cid_2"]、attempts=2、elapsedSecs=600
    let ok_report = make_report_with_status("node_dns", CheckStatus::Ok);
    let (dirty, resolved_events) = evaluate_resolutions_in_ledger_with(
        &mut ledger,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::BackgroundPreflight,
        "0.5.8",
        t0 + 600,
    );
    assert!(dirty);
    assert_eq!(resolved_events.len(), 1);
    let rev = &resolved_events[0];
    assert_eq!(rev["env"]["failedClientEventIds"], json!(["cid_1", "cid_2"]));
    assert_eq!(rev["env"]["failedClientEventId"], "cid_2");
    assert_eq!(rev["env"]["firstFailedAtUnix"], t0);
    assert_eq!(rev["env"]["attempts"], 2);
    assert_eq!(rev["env"]["elapsedSecs"], 600);
    assert_eq!(rev["env"]["resolvedAtUnix"], t0 + 600);

    // 3. HTTP 2xx 销账后，新发生的独立复发事故 cid_3 拥有全新的 failed_client_event_ids == ["cid_3"]，绝不混入旧 ID
    assert!(sync_ledger_entries_after_batch_2xx(
        &mut ledger,
        &resolved_events,
        "0.5.8",
        t0 + 610,
    ));
    assert!(ledger.entries.is_empty());

    assert!(sync_ledger_entries_after_batch_2xx(
        &mut ledger,
        &[mk_fail("fix_item_failed", "cid_3")],
        "0.5.8",
        t0 + 1800,
    ));
    assert_eq!(ledger.entries.len(), 1);
    assert_eq!(ledger.entries[0].attempts, 1);
    assert_eq!(ledger.entries[0].first_failed_at_unix, t0 + 1800);
    assert_eq!(ledger.entries[0].failed_client_event_id, "cid_3");
    assert_eq!(
        ledger.entries[0].failed_client_event_ids,
        vec!["cid_3".to_string()]
    );

    let (_, rec_resolved) = evaluate_resolutions_in_ledger_with(
        &mut ledger,
        |tag| is_tag_resolved_in_report(tag, &ok_report, None, ""),
        ResolutionTriggerSource::AutoFix,
        "0.5.8",
        t0 + 1920,
    );
    assert_eq!(rec_resolved.len(), 1);
    assert_eq!(rec_resolved[0]["env"]["failedClientEventIds"], json!(["cid_3"]));
    assert_eq!(rec_resolved[0]["env"]["attempts"], 1);
    assert_eq!(rec_resolved[0]["env"]["elapsedSecs"], 120);
}
