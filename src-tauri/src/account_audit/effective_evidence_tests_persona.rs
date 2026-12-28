#[cfg(test)]
mod persona {
use super::*;

#[test]
fn redteam_r2_p1_1_and_p1_2_withpersona_csp_cleared_and_negation_guard() {
    let rt = green_runtime();
    let weak_cases = [
        "2026-12-26T10:00:00Z [info] Content-Security-Policy: frame-src 'self' https://inquiry.withpersona.com https://cdn.withpersona.com",
        "2026-12-26T10:00:01Z [info] persona verification completed https://inquiry.withpersona.com/verify",
        r#"2026-12-26T10:00:02Z [info] {"url":"https://inquiry.withpersona.com/verify","kyc_status":"verified"}"#,
        "2026-12-26T10:00:03Z [info] withpersona completed orgId=1b241955-aaaa-4bbb-8ccc-111122223333",
        "2026-12-26T10:00:04Z [info] kyc verification passed https://withpersona.com/verify",
        "2026-12-26T10:00:05Z [info] identity verification approved https://inquiry.withpersona.com/verify",
    ];
    for line in weak_cases {
        let cls = log_line_classifier::classify_claude_log_line(line);
        assert!(cls.verify_confirmed_tags.is_empty(), "应判弱线索而非强阻断: {line}");
        assert!(cls.is_weak_persona_clue, "应标记为弱线索: {line}");
    }

    // 端到端验证 CSP 含 inquiry.withpersona.com 0 扣分
    let dir = tempdir().unwrap();
    let ctx = write_synced_sandbox(
        dir.path(),
        &format!("2026-12-27T09:00:00Z [info] ready orgId={ORG_A_FULL}\n"),
        Some("2026-12-26T10:00:00Z [info] Content-Security-Policy: frame-src 'self' https://inquiry.withpersona.com https://cdn.withpersona.com\n"),
    );
    let local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    assert_eq!(local.desktop.portal_verify_hits, 0);
    assert_eq!(local.desktop.weak_persona_clue_hits, 1);
    let cache_ok = make_cache(Some(ORG_A), NOW_MS - 60_000, make_cloud_snap(Some(ORG_A), NOW_MS - 60_000));
    let rep = build_account_audit_report_with_known(local, Some(&cache_ok), &rt, &HashMap::new());
    assert_eq!(rep.score_result.score, 100);
    assert_eq!(rep.topology.evidence_summary.as_ref().unwrap().risk_kind, "none");

    // 强阻断负例：verified=false / approved=false / dismissible=false / [preload] / login completed redirect 均严禁漏报
    let block_cases = [
        "2026-12-26T10:01:00Z [warn] withpersona inquiry required verified=false",
        "2026-12-26T10:01:01Z [warn] withpersona inquiry required approved=false",
        "2026-12-26T10:01:02Z [warn] withpersona inquiry required dismissible=false",
        "2026-12-26T10:01:03Z [warn] [preload] withpersona inquiry required",
        "[renderer.js:412] login completed redirect https://withpersona.com/inquiry?id=123 required",
        "[renderer.js:413] request completed withpersona challenge required",
        "[renderer.js:414] load completed https://inquiry.withpersona.com/verify",
    ];
    for line in block_cases {
        let cls = log_line_classifier::classify_claude_log_line(line);
        assert!(cls.verify_confirmed_tags.contains(&"persona_kyc_verification"), "强阻断漏报: {line}");
        assert!(!cls.is_weak_persona_clue, "强阻断不可标弱线索: {line}");
    }
}

#[test]
fn redteam_r2_p1_3_watchdog_no_unattributed_framing_and_captures_persona_kyc_org() {
    let dir = tempdir().unwrap();
    let log_text = format!(
        "2026-12-27T08:00:00Z [info] session ready orgId={ORG_A_FULL}\n\
         2026-12-27T08:05:00Z [error] account_banned: this account has been disabled\n"
    );
    let mut wd_audit = crate::watchdog::AccountLogAudit::default();
    crate::watchdog::audit_log_text_for_accounts(&log_text, &mut wd_audit);
    assert_eq!(wd_audit.unique_org_ids, vec![ORG_A.to_string()]);
    assert!(wd_audit.banned_org_ids.is_empty(), "无行内 orgId 封禁绝不可嫁祸当前组织");
    assert!(wd_audit.restricted_org_ids.is_empty());

    let ctx = write_synced_sandbox(dir.path(), &log_text, None);
    let local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    let (item, multi, _) =
        crate::preflight::evaluate_single_account_lock(&wd_audit, &local, &HashMap::new(), None);
    assert!(!multi);
    assert_eq!(item.status, crate::CheckStatus::Warn);
    assert!(item.summary.contains("环境封禁残留提醒"), "got: {}", item.summary);
    assert!(!item.summary.contains(DEMO_EMAIL_MASKED), "不得误点名当前号: {}", item.summary);

    // watchdog 命中 persona_kyc_verification（inquiry.withpersona.com）带 orgId -> 正确写入 portal_org_ids
    let persona_log = format!(
        "2026-12-27T08:10:00Z [warn] redirect https://inquiry.withpersona.com/verify?org={ORG_A_FULL}\n"
    );
    let mut wd_persona = crate::watchdog::AccountLogAudit::default();
    crate::watchdog::audit_log_text_for_accounts(&persona_log, &mut wd_persona);
    assert_eq!(wd_persona.portal_org_ids, vec![ORG_A.to_string()]);
    assert_eq!(wd_persona.restricted_org_ids, vec![ORG_A.to_string()]);
    assert!(wd_persona.banned_org_ids.is_empty());
}

#[test]
fn redteam_r2_p1_4_and_p2_2_preflight_cache_integration_and_composite_mix_headline() {
    let known = HashMap::new();
    let clean_audit = crate::watchdog::AccountLogAudit { unique_org_ids: vec![ORG_A.into()], ..Default::default() };
    let mut clean_local = LocalAccountAudit { scanned_at_ms: NOW_MS, ..Default::default() };
    clean_local.desktop.org_id_prefixes = vec![ORG_A.into()];
    clean_local.desktop.latest_active_org_prefix = Some(ORG_A.into());
    clean_local.claude_json.org_uuid_prefix8 = Some(ORG_A.into());
    clean_local.all_observed_org_prefixes = vec![ORG_A.into()];

    // P1-4a: #ban_latched 删日志后控制台单号锁 -> Fail + 拒绝确认（不假绿）
    let mut snap_ban = make_cloud_snap(Some(ORG_A), NOW_MS - 1_000);
    snap_ban.is_banned = true;
    snap_ban.chat_available = false;
    let mut cache_latched = make_cache(Some(ORG_A), NOW_MS - 1_000, snap_ban);
    mark_cache_ban_latched(&mut cache_latched);
    let (item_l, multi_l, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &clean_audit, &clean_local, Some(&cache_latched), &known, Some(ORG_A),
    );
    assert!(multi_l);
    assert_eq!(item_l.status, crate::CheckStatus::Fail);
    assert!(crate::preflight::validate_single_account_confirm_allowed_with_cache(
        &clean_audit, &clean_local, Some(&cache_latched), &known, &item_l, multi_l,
    ).is_err());

    // P1-4b: #ban_residue_unattributed 删日志后控制台单号锁 -> Warn（不假绿）+ 拒绝确认
    let mut cache_res = make_cache(Some(ORG_A), NOW_MS - 1_000, make_cloud_snap(Some(ORG_A), NOW_MS - 1_000));
    mark_cache_unattributed_ban_residue(&mut cache_res);
    let (item_r, multi_r, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &clean_audit, &clean_local, Some(&cache_res), &known, Some(ORG_A),
    );
    assert!(!multi_r);
    assert_eq!(item_r.status, crate::CheckStatus::Warn);
    assert!(item_r.summary.contains("环境封禁残留提醒"), "got: {}", item_r.summary);
    assert!(crate::preflight::validate_single_account_confirm_allowed_with_cache(
        &clean_audit, &clean_local, Some(&cache_res), &known, &item_r, multi_r,
    ).is_err());

    // P1-4c: C3 同组织严格晚于 portal_ts 的 clear + chat ok 在控制台单号锁中自动消解、允许确认且确认后通过（不死锁）
    let t_portal_ms: i64 = 1_798_192_800_000;
    let mut loc_c3 = clean_local.clone();
    loc_c3.desktop.portal_verify_hits = 1;
    loc_c3.desktop.portal_org_prefixes = vec![ORG_A.into()];
    loc_c3.desktop.portal_latest_at_ms = Some(t_portal_ms);
    loc_c3.desktop.portal_org_latest_at_ms.insert(ORG_A.into(), t_portal_ms);
    let audit_c3 = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into()],
        portal_org_ids: vec![ORG_A.into()],
        restricted_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    let cache_c3 = make_cache(Some(ORG_A), t_portal_ms + 86_400_000, make_cloud_snap(Some(ORG_A), t_portal_ms + 86_400_000));
    let (item_c3_warn, multi_c3, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &audit_c3, &loc_c3, Some(&cache_c3), &known, None,
    );
    assert!(!multi_c3);
    assert_eq!(item_c3_warn.fix_label.as_deref(), Some("确认继续使用当前号"), "got: {:?}", item_c3_warn);
    assert!(crate::preflight::validate_single_account_confirm_allowed_with_cache(
        &audit_c3, &loc_c3, Some(&cache_c3), &known, &item_c3_warn, multi_c3,
    ).is_ok());
    let (item_c3_ok, _, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &audit_c3, &loc_c3, Some(&cache_c3), &known, Some(ORG_A),
    );
    assert_eq!(item_c3_ok.status, crate::CheckStatus::Ok);

    // P2-2: 复合混登 + 高危污染（日志封禁 / Portal / 环境残留）均补充「并存在跨端/多号混登」
    let mut loc_mix = clean_local;
    loc_mix.claude_json.org_uuid_prefix8 = Some(ORG_B.into());
    loc_mix.cross_client_org_mismatch = true;
    loc_mix.desktop.account_banned_hits = 1;
    loc_mix.desktop.banned_org_hits.insert(ORG_A.into(), NOW_MS - 1_000);
    let topo_mix = effective_evidence::evaluate_topology_local_only(&loc_mix, &[], 0, &known);
    assert_eq!(topo_mix.hygiene_state, AccountHygieneState::HighRiskBanContamination);
    assert!(topo_mix.headline.contains("并存在跨端/多号混登"), "got: {}", topo_mix.headline);
}

#[test]
fn redteam_r3_p1_blocking_phrase_same_acct_c3_and_cloud_only_ban_hold() {
    // R3-P1-1: 同子句/多子句含显式阻断词 + 完成短语绝不可误降为弱线索
    for line in [
        "2026-12-27T10:00:00Z [warn] withpersona challenge required until identity verified",
        "2026-12-27T10:00:00Z [warn] https://inquiry.withpersona.com/verify blocked until persona verified",
        "2026-12-27T10:00:00Z [warn] withpersona verification required: inquiry must be completed",
        "2026-12-27T10:00:00Z [warn] persona check passed, redirect https://inquiry.withpersona.com/verify required",
        "2026-12-27T10:00:00Z [warn] persona_status=verified, redirect https://inquiry.withpersona.com/verify blocked",
        "2026-12-27T10:00:00Z [warn] persona verification not required, redirect https://inquiry.withpersona.com/verify blocked",
        "2026-12-27T10:00:00Z [warn] withpersona not required; inquiry challenge pending",
        "2026-12-27T10:00:00Z [warn] withpersona: email verification not required. identity verification required https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [warn] withpersona not required - kyc required",
        "2026-12-27T10:00:00Z [warn] redirect to https://inquiry.withpersona.com/verify status=completed",
        "2026-12-27T10:00:00Z [warn] redirect to https://inquiry.withpersona.com?status=completed",
        "2026-12-27T10:00:00Z [warn] redirect to https://withpersona.com/inquiry?status=completed",
        "2026-12-27T10:00:00Z [warn] {\"action\":\"redirect\",\"url\":\"https://inquiry.withpersona.com/verify?status=completed\"}",
        "2026-12-27T10:00:00Z [warn] {\"event\":\"http_request\",\"status\":\"completed\",\"url\":\"https://inquiry.withpersona.com/verify\"}",
        "2026-12-27T10:00:00Z [info] event=http_request status=completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] event=http_request url=https://inquiry.withpersona.com/verify status=completed",
        "2026-12-27T10:00:00Z [warn] redirected to https://inquiry.withpersona.com/verify?status=completed",
        "2026-12-27T10:00:00Z [warn] {\"action\":\"redirected\",\"url\":\"https://inquiry.withpersona.com/verify?status=completed\"}",
        "2026-12-27T10:00:00Z [warn] GET https://inquiry.withpersona.com/verify?status=completed",
        "2026-12-27T10:00:00Z [warn] nav https://inquiry.withpersona.com?status=completed",
        "2026-12-27T10:00:00Z [warn] email verification not required, redirect https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [warn] redirect https://inquiry.withpersona.com/verify?inquiry_status=completed",
        "2026-12-27T10:00:00Z [warn] GET inquiry.withpersona.com/verify?inquiry_status=completed",
        "2026-12-27T10:00:00Z [warn] nav //inquiry.withpersona.com/verify?kyc_status=verified",
        "2026-12-27T10:00:00Z [warn] GET /verify?inquiry_status=completed host=inquiry.withpersona.com",
        "2026-12-27T10:00:00Z [info] [persona] request status=completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] [persona] http_request status=completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] persona: navigation status=completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [warn] GET /verify#inquiry_status=completed host=inquiry.withpersona.com",
        "2026-12-27T10:00:00Z [warn] path=/inquiry?status=completed host=inquiry.withpersona.com",
        "2026-12-27T10:00:00Z [warn] GET inquiry.withpersona.com:443/inquiry?status=completed",
        "2026-12-27T10:00:00Z [warn] GET inquiry.withpersona.com:443/verify#inquiry_status=completed",
        "2026-12-27T10:00:00Z [info] [persona] preflight passed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] [persona] step1 completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] [persona] webview_init completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [warn] GET /inquiry/completed host=inquiry.withpersona.com",
        "2026-12-27T10:00:00Z [warn] path:/inquiry?status=completed host=inquiry.withpersona.com",
        "2026-12-27T10:00:00Z [warn] {\"url\":\"https:\\/\\/inquiry.withpersona.com\\/inquiry?status=completed\"}",
        "2026-12-27T10:00:00Z [info] withpersona_preflight passed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] withpersona_probe status=passed url=https://inquiry.withpersona.com/verify",
    ] {
        let cls = log_line_classifier::classify_claude_log_line(line);
        assert!(cls.verify_confirmed_tags.contains(&"persona_kyc_verification"), "must block: {line}");
        assert!(!cls.is_weak_persona_clue, "must not downgrade: {line}");
    }
    for ok_line in [
        "2026-12-27T10:00:00Z [info] withpersona webhook event=inquiry.completed url=https://inquiry.withpersona.com/verify",
        "2026-12-27T10:00:00Z [info] persona callback {\"url\":\"https://inquiry.withpersona.com/verify\",\"status\":\"completed\"}",
        "2026-12-27T10:00:00Z INFO url=https://inquiry.withpersona.com/verify kyc_status=verified",
        "2026-12-27T10:00:00Z INFO url=https://inquiry.withpersona.com/verify verification_required=false",
        "2026-12-27T10:00:00Z INFO withpersona verification_required=false https://inquiry.withpersona.com/verify",
        "2026-12-28T04:00:00Z [info] withpersona webhook response: inquiry completed",
        "2026-12-28T04:00:00Z [info] persona callback response: status=completed url=https://inquiry.withpersona.com/verify",
        "2026-12-28T04:00:00Z [info] [persona] post callback: inquiry approved url=https://inquiry.withpersona.com/verify",
    ] {
        let cls = log_line_classifier::classify_claude_log_line(ok_line);
        assert!(cls.verify_confirmed_tags.is_empty(), "cleared callback must not block: {ok_line}");
        assert!(cls.is_weak_persona_clue, "cleared callback should be weak clue: {ok_line}");
    }

    // R3-P1-2: 单一 accountId 关联双组织 + orgA 已过 C3 云端核验 -> 控制台单号锁不红灯死锁且允许确认
    let t_portal_ms: i64 = 1_798_192_800_000;
    let mut loc_multi = LocalAccountAudit { profile_id: "default".into(), scanned_at_ms: NOW_MS, ..Default::default() };
    loc_multi.desktop.org_id_prefixes = vec![ORG_A.into(), ORG_B.into()];
    loc_multi.desktop.latest_active_org_prefix = Some(ORG_A.into());
    loc_multi.desktop.account_id_prefixes = vec!["acct1111".into()];
    loc_multi.desktop.portal_verify_hits = 1;
    loc_multi.desktop.portal_org_prefixes = vec![ORG_A.into()];
    loc_multi.desktop.portal_latest_at_ms = Some(t_portal_ms);
    loc_multi.desktop.portal_org_latest_at_ms.insert(ORG_A.into(), t_portal_ms);
    loc_multi.claude_json.org_uuid_prefix8 = Some(ORG_A.into());
    loc_multi.claude_json.account_uuid_prefix8 = Some("acct1111".into());
    loc_multi.all_observed_org_prefixes = vec![ORG_A.into(), ORG_B.into()];
    let audit_multi = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into(), ORG_B.into()],
        unique_account_ids: vec!["acct1111".into()],
        portal_org_ids: vec![ORG_A.into()],
        restricted_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    let cache_c3 = make_cache(Some(ORG_A), t_portal_ms + 86_400_000, make_cloud_snap(Some(ORG_A), t_portal_ms + 86_400_000));
    let (item_m, multi_m, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &audit_multi, &loc_multi, Some(&cache_c3), &HashMap::new(), None,
    );
    assert!(!multi_m, "same-account multi-org after C3 clear must not Fail: {:?}", item_m);
    assert_eq!(item_m.fix_label.as_deref(), Some("确认继续使用当前号"));
    assert!(crate::preflight::validate_single_account_confirm_allowed_with_cache(
        &audit_multi, &loc_multi, Some(&cache_c3), &HashMap::new(), &item_m, multi_m,
    ).is_ok());

    // R3-P1-3: 本地洁净但纯云端 is_banned / portal_hold -> 拓扑与控制台单号锁必须 100% 同步拦截
    let dir = tempdir().unwrap();
    let ctx = write_synced_sandbox(dir.path(), &format!("2026-12-27T09:00:00Z [info] ok orgId={ORG_A_FULL}\n"), None);
    let clean_local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    let clean_audit = crate::watchdog::AccountLogAudit { unique_org_ids: vec![ORG_A.into()], ..Default::default() };

    let mut snap_ban = make_cloud_snap(Some(ORG_A), NOW_MS - 1_000);
    snap_ban.is_banned = true;
    snap_ban.chat_available = false;
    let cache_cloud_ban = make_cache(Some(ORG_A), NOW_MS - 1_000, snap_ban);
    let rep_cb = build_account_audit_report_with_known(clean_local.clone(), Some(&cache_cloud_ban), &green_runtime(), &HashMap::new());
    assert_eq!(rep_cb.score_result.score, 15);
    assert_eq!(rep_cb.topology.hygiene_state, AccountHygieneState::HighRiskBanContamination);
    assert_eq!(rep_cb.topology.evidence_summary.as_ref().unwrap().risk_kind, "confirmed_ban_or_race");
    assert!(rep_cb.topology.evidence_summary.as_ref().unwrap().cloud_confirmed_ban);
    let (item_cb, multi_cb, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &clean_audit, &clean_local, Some(&cache_cloud_ban), &HashMap::new(), Some(ORG_A),
    );
    assert!(multi_cb && item_cb.status == crate::CheckStatus::Fail);
    assert!(crate::preflight::validate_single_account_confirm_allowed_with_cache(
        &clean_audit, &clean_local, Some(&cache_cloud_ban), &HashMap::new(), &item_cb, multi_cb,
    ).is_err());

    let mut snap_hold = make_cloud_snap(Some(ORG_A), NOW_MS - 1_000);
    snap_hold.portal_hold = true;
    snap_hold.portal_state = "hold".into();
    let cache_cloud_hold = make_cache(Some(ORG_A), NOW_MS - 1_000, snap_hold);
    let rep_ch = build_account_audit_report_with_known(clean_local.clone(), Some(&cache_cloud_hold), &green_runtime(), &HashMap::new());
    assert_eq!(rep_ch.score_result.score, 35);
    assert_eq!(rep_ch.topology.hygiene_state, AccountHygieneState::HighRiskBanContamination);
    assert_eq!(rep_ch.topology.evidence_summary.as_ref().unwrap().risk_kind, "portal_pending");
    assert!(rep_ch.topology.evidence_summary.as_ref().unwrap().cloud_portal_hold);
    assert!(rep_ch.topology.headline.contains("云端核验触发 Portal 挂起"), "带 org 纯云端 hold 也应标明云端挂起: {}", rep_ch.topology.headline);
    assert!(rep_ch.topology.detail.contains("本地日志无拦截记录"), "got: {}", rep_ch.topology.detail);
    assert_eq!(rep_ch.cloud_snapshot.as_ref().map(|s| s.portal_state.as_str()), Some("hold"), "纯云端 hold 不得篡改为 local_hold");
    let mut snap_hold_no_org = make_cloud_snap(None, NOW_MS - 1_000);
    snap_hold_no_org.portal_hold = true;
    snap_hold_no_org.portal_state = "hold".into();
    let cache_hold_no_org = make_cache(None, NOW_MS - 1_000, snap_hold_no_org);
    let empty_local = LocalAccountAudit { profile_id: "default".into(), scanned_at_ms: NOW_MS, ..Default::default() };
    let rep_no_org = build_account_audit_report_with_known(empty_local, Some(&cache_hold_no_org), &green_runtime(), &HashMap::new());
    assert!(rep_no_org.topology.headline.contains("云端核验触发 Portal 挂起"), "got: {}", rep_no_org.topology.headline);
    assert!(!rep_no_org.topology.headline.contains("本地日志命中"), "got: {}", rep_no_org.topology.headline);
    let (item_ch, multi_ch, _) = crate::preflight::evaluate_single_account_lock_with_cache(
        &clean_audit, &clean_local, Some(&cache_cloud_hold), &HashMap::new(), Some(ORG_A),
    );
    assert!(!multi_ch && item_ch.status == crate::CheckStatus::Warn);
    assert!(item_ch.guide.contains("云端核验结果"), "纯云端 hold 不可虚报本地日志命中: {}", item_ch.guide);
    assert!(!item_ch.guide.contains("本机日志记录了"), "got: {}", item_ch.guide);
    assert!(crate::preflight::validate_single_account_confirm_allowed_with_cache(
        &clean_audit, &clean_local, Some(&cache_cloud_hold), &HashMap::new(), &item_ch, multi_ch,
    ).is_err());
}

#[test]
fn persona_entry_metadata_does_not_clear_lock() {
    let known = HashMap::new();
    let audit = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    for event in [
        "https://inquiry.withpersona.com/verify email verification completed",
        "https://inquiry.withpersona.com/verify phone verification passed",
        "https://inquiry.withpersona.com/verify route=verification.completed",
        "https://inquiry.withpersona.com/verify?source=frame-src",
        "withpersona https://inquiry.withpersona.com/verify email not required",
        "https://inquiry.withpersona.com/verify route=verification-completed",
        "https://inquiry.withpersona.com/verify route=/verification-completed",
        "https://inquiry.withpersona.com/verify?asset=cdn.withpersona.com",
        "https://inquiry.withpersona.com/verify blocked rel=preload",
        r"https:\/\/withpersona.com\/verify?asset=cdn.withpersona.com",
    ] {
        let dir = tempdir().unwrap();
        let log = format!("2026-12-27T10:00:00Z [warn] {event} orgId={ORG_A_FULL}\n");
        let ctx = write_synced_sandbox(dir.path(), &log, None);
        let local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
        assert_eq!(local.desktop.portal_verify_hits, 1, "{event}");
        assert_eq!(local.desktop.weak_persona_clue_hits, 0);
        let (item, multi, _) = crate::preflight::evaluate_single_account_lock(&audit, &local, &known, None);
        let err = crate::preflight::validate_single_account_confirm_allowed(
            &audit, &local, &known, &item, multi,
        ).unwrap_err();
        assert!(err.contains("身份验证待复核"), "{event}: {err}");
    }
}
}
