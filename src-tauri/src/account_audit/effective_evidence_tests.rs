//! 账户拓扑「零计数高危污染误点名」全套回归合同单测（C1–C7 + 原机对照 + 异常注入 + preflight 共享口径）

#[cfg(test)]
mod tests {
use super::super::*;
use crate::account_audit::cloud_probe::CloudProbeSnapshot;
use crate::account_audit::local_scan::{DesktopDataRoot, ProfileContext};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

const ORG_A_FULL: &str = "1b241955-aaaa-4bbb-8ccc-111122223333";
const ORG_A: &str = "1b241955";
const ORG_B: &str = "9999bbbb";
const DEMO_EMAIL: &str = "demo01@example.test";
const DEMO_EMAIL_MASKED: &str = "dem***01@example.test";
// 2026-12-27T10:00:00Z
const NOW_MS: i64 = 1_798_365_600_000;

fn green_runtime() -> RuntimeGuardContext {
    RuntimeGuardContext {
        clash_online: true,
        clash_port: 7897,
        tun_online: true,
        group_rules_ok: true,
        fake_ip_dns_ok: true,
        auto_kill_switch_enabled: true,
        current_node: Some("US-Static-01".into()),
        exit_country: Some("US".into()),
        exit_colo: Some("SJC".into()),
        ..Default::default()
    }
}

fn make_cloud_snap(org: Option<&str>, verified_at_ms: i64) -> CloudProbeSnapshot {
    CloudProbeSnapshot {
        verified_at_ms,
        checked_at_iso: "2026-12-27T09:00:00Z".into(),
        email_masked: Some(DEMO_EMAIL_MASKED.into()),
        org_id_prefix8: org.map(ToString::to_string),
        plan: "Pro".into(),
        merchant_channel: Some("Stripe 直付".into()),
        workspace_geo: Some("US".into()),
        edge_country: Some("US".into()),
        edge_colo: Some("SJC".into()),
        account_age_days: Some(90),
        account_age_hours: Some(90 * 24),
        account_created_at: None,
        subscription_age_days: Some(30),
        subscription_age_hours: Some(30 * 24),
        subscription_created_at: None,
        subscription_created_at_source: Some(
            subscription_label::SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.into(),
        ),
        subscription_ends_at: None,
        subscription_ends_at_kind: None,
        chat_available: true,
        chat_probe_state: "ok".into(),
        is_banned: false,
        appeals_redirect_enabled: false,
        has_monitoring_notice: false,
        active_flag_types: Vec::new(),
        warning_summary_zh: None,
        persona_kyc_status: None,
        kyc_probe_ok: true,
        persona_kyc_completed_at: None,
        persona_kyc_age_hours: None,
        portal_hold: false,
        portal_state: "clear".into(),
        five_hour_pct: Some(12.0),
        five_hour_resets_at: None,
        seven_day_pct: Some(25.0),
        seven_day_resets_at: None,
        warnings: Vec::new(),
    }
}

fn make_cache(org: Option<&str>, verified_at_ms: i64, snap: CloudProbeSnapshot) -> ProfileCloudCache {
    ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: org.map(ToString::to_string),
        verify_count: 1,
        last_verified_at_ms: Some(verified_at_ms),
        last_snapshot: Some(snap),
    }
}

fn write_synced_sandbox(root: &Path, main_log: &str, web_log: Option<&str>) -> ProfileContext {
    let cli_dir = root.join("cli");
    let desk_dir = root.join("desktop");
    let logs_dir = desk_dir.join("logs");
    fs::create_dir_all(&cli_dir).unwrap();
    fs::create_dir_all(&logs_dir).unwrap();

    let claude_json = root.join(".claude.json");
    let cj_body = serde_json::json!({
        "firstStartTime": "2026-06-01T00:00:00Z",
        "oauthAccount": {
            "emailAddress": DEMO_EMAIL,
            "organizationUuid": ORG_A_FULL,
            "accountUuid": "acct1111-aaaa-4bbb-8ccc-111122223333",
            "organizationType": "claude_pro",
            "billingType": "stripe_subscription",
            "accountCreatedAt": "2026-06-01T00:00:00Z",
            "subscriptionCreatedAt": "2026-07-01T00:00:00Z"
        }
    });
    fs::write(&claude_json, serde_json::to_string(&cj_body).unwrap()).unwrap();
    fs::write(
        cli_dir.join("settings.json"),
        r#"{"env":{"DISABLE_TELEMETRY":"1","DISABLE_ERROR_REPORTING":"1","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1","DISABLE_BUG_COMMAND":"1"}}"#,
    )
    .unwrap();
    fs::write(logs_dir.join("main.log"), main_log).unwrap();
    if let Some(wl) = web_log {
        fs::write(logs_dir.join("claude.ai-web.log"), wl).unwrap();
    }

    ProfileContext {
        profile_id: "default".into(),
        cli_config_dir: Some(cli_dir),
        claude_json_path: Some(claude_json),
        desktop_data_dirs: vec![DesktopDataRoot {
            kind: "RoamingAppData".into(),
            dir: desk_dir,
        }],
        expected_geo: Some("US".into()),
        bound_proxy_port: Some(7897),
        scan_system_env: false,
    }
}

#[test]
fn baseline_a1_a2_clean_synced_and_missing_or_corrupt_cache_toleration() {
    let dir = tempdir().unwrap();
    let ctx = write_synced_sandbox(
        dir.path(),
        &format!("2026-12-27T09:00:00Z [info] session ready orgId={ORG_A_FULL}\n"),
        None,
    );
    let local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    let rt = green_runtime();

    // A1: 缓存缺失 -> 不 panic，LocalOnly 76/100，CleanSyncedSingle，risk_kind = none
    let missing_cache_path = dir.path().join("missing-cache.json");
    assert!(load_profile_cloud_cache_for_local(&missing_cache_path, "default", &local).is_none());
    let rep_a1 = build_account_audit_report_with_known(local.clone(), None, &rt, &HashMap::new());
    assert_eq!(rep_a1.topology.hygiene_state, AccountHygieneState::CleanSyncedSingle);
    let sum_a1 = rep_a1.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_a1.risk_kind, "none");
    assert_eq!(sum_a1.action_hint, "none");
    assert_eq!(rep_a1.score_result.score, 76);

    // 损坏 JSON 缓存 -> 安全降级 None，绝不误报封禁
    let corrupt_cache_path = dir.path().join("corrupt-cache.json");
    fs::write(&corrupt_cache_path, "{broken-json").unwrap();
    assert!(load_profile_cloud_cache_for_local(&corrupt_cache_path, "default", &local).is_none());

    // A2: 同组织健康云端 -> 100/100，CleanSyncedSingle
    let cache_ok = make_cache(Some(ORG_A), NOW_MS - 60_000, make_cloud_snap(Some(ORG_A), NOW_MS - 60_000));
    let rep_a2 = build_account_audit_report_with_known(local, Some(&cache_ok), &rt, &HashMap::new());
    assert_eq!(rep_a2.topology.hygiene_state, AccountHygieneState::CleanSyncedSingle);
    assert_eq!(rep_a2.score_result.score, 100);
    assert_eq!(rep_a2.topology.evidence_summary.as_ref().unwrap().risk_kind, "none");
}

#[test]
fn contract_c1_unattributed_ban_residue_never_frames_current_org_and_clears_on_newer_cloud() {
    let dir = tempdir().unwrap();
    let cache_path = dir.path().join("audit-cache.json");
    let rt = green_runtime();

    // 1. 先扫含无 orgId 封禁行 -> 锁存 __unattributed_local_ban__，同时当下直接生成报告也不点名当前号
    let ctx_with_log = write_synced_sandbox(
        dir.path(),
        &format!(
            "2026-12-26T10:00:00Z [error] account_banned: this account has been disabled\n\
             2026-12-27T09:00:00Z [info] active session orgId={ORG_A_FULL}\n"
        ),
        None,
    );
    let local_with_log = local_scan::scan_local_profile_at(&ctx_with_log, NOW_MS - 3_600_000);
    assert_eq!(local_with_log.desktop.unattributed_ban_hits, 1);
    let loaded_first = load_profile_cloud_cache_for_local(&cache_path, "default", &local_with_log);
    let rep_log_only = build_account_audit_report_with_known(
        local_with_log,
        loaded_first.as_ref(),
        &rt,
        &HashMap::new(),
    );
    let sum_log = rep_log_only.topology.evidence_summary.as_ref().unwrap();
    assert!(sum_log.unattributed_ban_residue);
    assert!(sum_log.latched_exact_ban_orgs.is_empty());
    assert_eq!(sum_log.risk_kind, "env_ban_residue");
    assert_eq!(sum_log.action_hint, "inspect_residue");
    assert!(rep_log_only.topology.headline.contains("环境封禁残留提醒"));
    assert!(!rep_log_only.topology.headline.contains(ORG_A));
    assert!(!rep_log_only.topology.headline.contains(DEMO_EMAIL_MASKED));
    assert!(rep_log_only.score_result.score <= 55 && rep_log_only.score_result.score > 15);

    // 2. 删除封禁日志仅留干净 ORG_A -> 重载得 #ban_residue_unattributed 缓存
    fs::write(
        dir.path().join("desktop").join("logs").join("main.log"),
        format!("2026-12-27T09:30:00Z [info] active session orgId={ORG_A_FULL}\n"),
    )
    .unwrap();
    let local_clean = local_scan::scan_local_profile_at(&ctx_with_log, NOW_MS);
    assert_eq!(local_clean.desktop.account_banned_hits, 0);
    let loaded_residue =
        load_profile_cloud_cache_for_local(&cache_path, "default", &local_clean).unwrap();
    assert!(is_cache_unattributed_ban_residue(Some(&loaded_residue)));
    let rep_cache_residue = build_account_audit_report_with_known(
        local_clean.clone(),
        Some(&loaded_residue),
        &rt,
        &HashMap::new(),
    );
    let sum_cache = rep_cache_residue.topology.evidence_summary.as_ref().unwrap();
    assert!(sum_cache.unattributed_ban_residue);
    assert!(sum_cache.latched_exact_ban_orgs.is_empty());
    assert_eq!(sum_cache.risk_kind, "env_ban_residue");
    assert_eq!(sum_cache.action_hint, "inspect_residue");
    assert!(!rep_cache_residue.topology.headline.contains(ORG_A));
    assert!(!rep_cache_residue.topology.headline.contains(DEMO_EMAIL_MASKED));
    assert_eq!(rep_cache_residue.score_result.score, 55);

    // 3. 写入严格晚于锁存时间的同组织健康云端快照（Case 1c）-> 消解环境残留，恢复 100/100 + CleanSyncedSingle
    let newer_ms = NOW_MS + 60_000;
    let healthy_cache = make_cache(Some(ORG_A), newer_ms, make_cloud_snap(Some(ORG_A), newer_ms));
    save_profile_cloud_cache(&cache_path, &healthy_cache).unwrap();
    let local_after = local_scan::scan_local_profile_at(&ctx_with_log, newer_ms + 1_000);
    let loaded_cleared =
        load_profile_cloud_cache_for_local(&cache_path, "default", &local_after).unwrap();
    assert!(!is_cache_unattributed_ban_residue(Some(&loaded_cleared)));
    let rep_cleared = build_account_audit_report_with_known(
        local_after,
        Some(&loaded_cleared),
        &rt,
        &HashMap::new(),
    );
    assert_eq!(rep_cleared.topology.hygiene_state, AccountHygieneState::CleanSyncedSingle);
    assert_eq!(rep_cleared.topology.evidence_summary.as_ref().unwrap().risk_kind, "none");
    assert_eq!(rep_cleared.score_result.score, 100);
}

#[test]
fn contract_c2_confirmed_log_ban_and_exact_latched_cache_resist_portal_clear() {
    let dir = tempdir().unwrap();
    let cache_path = dir.path().join("audit-cache.json");
    let rt = green_runtime();

    // B1: 日志明确归属 ORG_A 封禁，并混入历史 Portal 记录 + 较晚 Portal clear 云端快照 -> 绝不得被 Portal clear 洗白
    let ctx = write_synced_sandbox(
        dir.path(),
        &format!("2026-12-26T08:00:00Z [error] account_banned orgId={ORG_A_FULL}\n"),
        Some(&format!("2026-12-25T08:00:00Z [warn] redirect https://portal.anthropic.com/verify?org={ORG_A_FULL}\n")),
    );
    let local_b1 = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    let loaded_b1 = load_profile_cloud_cache_for_local(&cache_path, "default", &local_b1);
    let snap_portal_clear = make_cloud_snap(Some(ORG_A), NOW_MS - 1_000);
    let mut cache_with_clear = loaded_b1.unwrap_or_else(|| make_cache(Some(ORG_A), NOW_MS - 1_000, snap_portal_clear.clone()));
    cache_with_clear.last_verified_at_ms = Some(NOW_MS - 1_000);
    cache_with_clear.last_snapshot = Some(snap_portal_clear);

    let rep_b1 = build_account_audit_report_with_known(local_b1, Some(&cache_with_clear), &rt, &HashMap::new());
    let sum_b1 = rep_b1.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_b1.log_ban_hits, 1);
    assert_eq!(sum_b1.risk_kind, "confirmed_ban_or_race");
    assert_eq!(sum_b1.action_hint, "clean_both");
    assert!(rep_b1.topology.headline.contains("日志封禁"));
    assert!(rep_b1.topology.headline.contains(ORG_A) || rep_b1.topology.headline.contains(DEMO_EMAIL_MASKED));
    assert!(rep_b1.score_result.score <= 15);

    // B2: 删除封禁日志后重载，命中精确 #ban_latched -> 明确标为「历史封禁缓存」且锁死 <=15
    fs::write(
        dir.path().join("desktop").join("logs").join("main.log"),
        format!("2026-12-27T09:00:00Z [info] ok orgId={ORG_A_FULL}\n"),
    )
    .unwrap();
    fs::remove_file(dir.path().join("desktop").join("logs").join("claude.ai-web.log")).unwrap();
    let local_b2 = local_scan::scan_local_profile_at(&ctx, NOW_MS + 60_000);
    assert_eq!(local_b2.desktop.account_banned_hits, 0);
    let loaded_b2 = load_profile_cloud_cache_for_local(&cache_path, "default", &local_b2).unwrap();
    assert!(is_cache_ban_latched(Some(&loaded_b2)));
    let rep_b2 = build_account_audit_report_with_known(local_b2, Some(&loaded_b2), &rt, &HashMap::new());
    let sum_b2 = rep_b2.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_b2.log_ban_hits, 0);
    assert_eq!(sum_b2.latched_exact_ban_orgs, vec![ORG_A.to_string()]);
    assert_eq!(sum_b2.risk_kind, "confirmed_ban_or_race");
    assert_eq!(sum_b2.action_hint, "clean_both");
    assert!(rep_b2.topology.headline.contains("历史封禁缓存"));
    assert!(!rep_b2.topology.headline.contains("日志封禁"));
    assert!(rep_b2.score_result.score <= 15);
}

#[test]
fn contract_c3_and_c4_portal_strict_timestamp_probe_and_cross_org_matrix() {
    let dir = tempdir().unwrap();
    let rt = green_runtime();
    // 2026-12-25T10:00:00Z
    let t_portal_ms: i64 = 1_798_192_800_000;
    let ctx = write_synced_sandbox(
        dir.path(),
        &format!("2026-12-27T09:00:00Z [info] ready orgId={ORG_A_FULL}\n"),
        Some(&format!(
            "2026-12-25T10:00:00Z [warn] nav https://portal.anthropic.com/verify?org={ORG_A_FULL}\n"
        )),
    );
    let local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    assert_eq!(local.desktop.portal_verify_hits, 1);
    assert_eq!(local.desktop.portal_latest_at_ms, Some(t_portal_ms));

    // C3: 同组织严格晚于 portal_ts + clear + chat ok -> 110/110 且 CleanSyncedSingle（无分裂！）
    let newer_ms = t_portal_ms + 86_400_000;
    let cache_c3 = make_cache(Some(ORG_A), newer_ms, make_cloud_snap(Some(ORG_A), newer_ms));
    let rep_c3 = build_account_audit_report_with_known(local.clone(), Some(&cache_c3), &rt, &HashMap::new());
    let sum_c3 = rep_c3.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(rep_c3.topology.hygiene_state, AccountHygieneState::CleanSyncedSingle);
    assert_eq!(sum_c3.cleared_portal_orgs, vec![ORG_A.to_string()]);
    assert!(sum_c3.pending_portal_orgs.is_empty());
    assert_eq!(sum_c3.portal_raw_hits, 1);
    assert_eq!(sum_c3.risk_kind, "none");
    assert_eq!(sum_c3.action_hint, "none");
    assert_eq!(rep_c3.score_result.score, 110);
    assert_eq!(rep_c3.score_result.max_score, 110);
    assert_eq!(rep_c3.pending_issue_count, 0);
    assert!(!rep_c3.has_danger_issue);

    // C4 断言复用：全部不放行变体必须 portal_pending、不含「封禁号」、<=35、max_score=100
    let assert_c4_hold = |label: &str, rep: &AccountAuditReport| {
        let sum = rep.topology.evidence_summary.as_ref().unwrap();
        assert_eq!(sum.pending_portal_orgs, vec![ORG_A.to_string()], "{label}");
        assert!(sum.cleared_portal_orgs.is_empty(), "{label}");
        assert_eq!(sum.risk_kind, "portal_pending", "{label}");
        assert_eq!(sum.action_hint, "reverify_portal", "{label}");
        assert!(rep.topology.headline.contains("身份验证待复核"), "{label}: {}", rep.topology.headline);
        assert!(!rep.topology.headline.contains("封禁号"), "{label}: {}", rep.topology.headline);
        assert!(rep.score_result.score <= 35, "{label}: score={}", rep.score_result.score);
        assert_eq!(rep.score_result.max_score, 100, "{label}");
    };

    // C4a: 早于 portal_ts
    let earlier_ms = t_portal_ms - 86_400_000;
    let c_earlier = make_cache(Some(ORG_A), earlier_ms, make_cloud_snap(Some(ORG_A), earlier_ms));
    assert_c4_hold("earlier", &build_account_audit_report_with_known(local.clone(), Some(&c_earlier), &rt, &HashMap::new()));

    // C4b: 等于 portal_ts (==)
    let c_equal = make_cache(Some(ORG_A), t_portal_ms, make_cloud_snap(Some(ORG_A), t_portal_ms));
    assert_c4_hold("equal", &build_account_audit_report_with_known(local.clone(), Some(&c_equal), &rt, &HashMap::new()));

    for (state, kyc) in [("unknown", None), ("", None), ("restricted", None), ("ok", Some("pending"))] {
        let mut snap = make_cloud_snap(Some(ORG_A), newer_ms);
        snap.chat_probe_state = state.into();
        snap.persona_kyc_status = kyc.map(str::to_owned);
        let cache = make_cache(Some(ORG_A), newer_ms, snap);
        assert_c4_hold(state, &build_account_audit_report_with_known(local.clone(), Some(&cache), &rt, &HashMap::new()));
    }

    // C4d: 跨组织云端核验（ORG_B 的 clear 绝不放行 ORG_A）
    let c_cross_org = make_cache(Some(ORG_B), newer_ms, make_cloud_snap(Some(ORG_B), newer_ms));
    assert_c4_hold("cross_org", &build_account_audit_report_with_known(local.clone(), Some(&c_cross_org), &rt, &HashMap::new()));

    // C4e: 本地时间戳缺失
    let mut local_no_ts = local.clone();
    local_no_ts.desktop.portal_latest_at_ms = None;
    local_no_ts.desktop.portal_org_latest_at_ms.clear();
    assert_c4_hold("missing_ts", &build_account_audit_report_with_known(local_no_ts, Some(&cache_c3), &rt, &HashMap::new()));

    // C4f: 本地时间戳解析失败
    let mut local_unparsed = local;
    local_unparsed.desktop.portal_has_unparsed_ts = true;
    local_unparsed.desktop.portal_org_unparsed_ts.push(ORG_A.into());
    assert_c4_hold("unparsed_ts", &build_account_audit_report_with_known(local_unparsed, Some(&cache_c3), &rt, &HashMap::new()));
}

#[test]
fn contract_c5_and_c6_withpersona_weak_clues_vs_old_real_portal_url() {
    let rt = green_runtime();

    // C5: 无害 withpersona 静态资源 / CSP / 否定 / 已通过上下文（含 35 天前与近期）-> 仅弱线索，0 扣分
    let dir_c5 = tempdir().unwrap();
    let weak_lines = format!(
        "2026-11-22T10:00:00Z [info] load https://cdn.withpersona.com/dist/persona-v4.js orgId={ORG_A_FULL}\n\
         2026-11-22T10:00:01Z [info] csp connect-src https://withpersona.com/api orgId={ORG_A_FULL}\n\
         2026-12-26T10:00:00Z [info] withpersona inquiry status=approved orgId={ORG_A_FULL}\n\
         2026-12-26T10:00:01Z [info] withpersona verification not required orgId={ORG_A_FULL}\n\
         2026-12-26T10:00:02Z [info] withpersona check verified=true orgId={ORG_A_FULL}\n\
         2026-11-22T10:00:05Z [warn] HTTP 429 rate_limit_error\n"
    );
    let ctx_c5 = write_synced_sandbox(
        dir_c5.path(),
        &format!("2026-12-27T09:00:00Z [info] ready orgId={ORG_A_FULL}\n"),
        Some(&weak_lines),
    );
    let local_c5 = local_scan::scan_local_profile_at(&ctx_c5, NOW_MS);
    assert_eq!(local_c5.desktop.portal_verify_hits, 0);
    assert!(local_c5.desktop.portal_org_prefixes.is_empty());
    assert_eq!(local_c5.desktop.weak_persona_clue_hits, 5);
    assert_eq!(local_c5.desktop.rate_limit_429_hits, 0, "35 天前 429 应已被 7d 窗过滤");

    let cache_ok = make_cache(Some(ORG_A), NOW_MS - 60_000, make_cloud_snap(Some(ORG_A), NOW_MS - 60_000));
    let rep_c5 = build_account_audit_report_with_known(local_c5, Some(&cache_ok), &rt, &HashMap::new());
    let sum_c5 = rep_c5.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(rep_c5.topology.hygiene_state, AccountHygieneState::CleanSyncedSingle);
    assert_eq!(sum_c5.weak_persona_clue_hits, 5);
    assert_eq!(sum_c5.risk_kind, "none");
    assert_eq!(rep_c5.score_result.score, 100);

    // 明确阻断 withpersona 仍必须命中 verify_confirmed_tags
    let blocking = log_line_classifier::classify_claude_log_line(
        &format!("2026-12-26T10:00:00Z [warn] redirect https://inquiry.withpersona.com/verify?org={ORG_A_FULL}"),
    );
    assert!(!blocking.verify_confirmed_tags.is_empty());
    assert!(!blocking.is_weak_persona_clue);

    // C6: 35 天前明确验证 URL 且无更晚云端核验 -> 仍保留待复核与观测时间，不凭年龄放行
    let dir_c6 = tempdir().unwrap();
    let ctx_c6 = write_synced_sandbox(
        dir_c6.path(),
        &format!("2026-12-27T09:00:00Z [info] ready orgId={ORG_A_FULL}\n"),
        Some(&format!(
            "2026-11-22T10:00:00Z [warn] redirect https://portal.anthropic.com/verify?org={ORG_A_FULL}\n\
             2026-11-22T10:00:05Z [warn] HTTP 429 rate_limit_error\n"
        )),
    );
    let local_c6 = local_scan::scan_local_profile_at(&ctx_c6, NOW_MS);
    assert_eq!(local_c6.desktop.portal_verify_hits, 1);
    assert_eq!(local_c6.desktop.rate_limit_429_hits, 0);
    assert!(local_c6.desktop.portal_latest_at_ms.is_some());
    let rep_c6 = build_account_audit_report_with_known(local_c6, None, &rt, &HashMap::new());
    let sum_c6 = rep_c6.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_c6.pending_portal_orgs, vec![ORG_A.to_string()]);
    assert!(sum_c6.portal_latest_at_ms.is_some());
    assert_eq!(sum_c6.risk_kind, "portal_pending");
    assert_eq!(sum_c6.action_hint, "reverify_portal");
    assert!(rep_c6.topology.headline.contains("身份验证待复核"));
    assert!(!rep_c6.topology.headline.contains("封禁号"));
    assert!(rep_c6.score_result.score <= 35);
}

#[test]
fn contract_c7_composite_partial_portal_clear_never_exempts_coexisting_risks() {
    let rt = green_runtime();
    let t_portal_ms: i64 = 1_798_192_800_000;
    let newer_ms = t_portal_ms + 86_400_000;
    let cache_a_clear = make_cache(Some(ORG_A), newer_ms, make_cloud_snap(Some(ORG_A), newer_ms));

    let make_base_local = || {
        let mut local = LocalAccountAudit {
            scanned_at_ms: NOW_MS,
            ..Default::default()
        };
        local.desktop.org_id_prefixes = vec![ORG_A.into()];
        local.desktop.latest_active_org_prefix = Some(ORG_A.into());
        local.claude_json.org_uuid_prefix8 = Some(ORG_A.into());
        local.claude_json.email_masked = Some(DEMO_EMAIL_MASKED.into());
        local.desktop.portal_verify_hits = 1;
        local.desktop.portal_org_prefixes = vec![ORG_A.into()];
        local.desktop.portal_latest_at_ms = Some(t_portal_ms);
        local.desktop.portal_org_latest_at_ms.insert(ORG_A.into(), t_portal_ms);
        local.all_observed_org_prefixes = vec![ORG_A.into()];
        local
    };

    // C7a: A 已过 Portal + B 待验证 -> 仅消解 A，保留 B 待验证
    let mut loc_b = make_base_local();
    loc_b.desktop.portal_verify_hits = 2;
    loc_b.desktop.portal_org_prefixes.push(ORG_B.into());
    loc_b.desktop.portal_org_latest_at_ms.insert(ORG_B.into(), t_portal_ms);
    loc_b.all_observed_org_prefixes.push(ORG_B.into());
    let rep_b = build_account_audit_report_with_known(loc_b, Some(&cache_a_clear), &rt, &HashMap::new());
    let sum_b = rep_b.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_b.cleared_portal_orgs, vec![ORG_A.to_string()]);
    assert_eq!(sum_b.pending_portal_orgs, vec![ORG_B.to_string()]);
    assert_eq!(sum_b.risk_kind, "portal_pending");
    assert!(rep_b.score_result.score <= 55);

    // C7b: A 已过 Portal + 跨组织 404 -> 保留 404 高危
    let mut loc_404 = make_base_local();
    loc_404.desktop.cross_org_404_hits = 2;
    let rep_404 = build_account_audit_report_with_known(loc_404, Some(&cache_a_clear), &rt, &HashMap::new());
    let sum_404 = rep_404.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_404.cleared_portal_orgs, vec![ORG_A.to_string()]);
    assert_eq!(sum_404.cross_org_404_hits, 2);
    assert_eq!(sum_404.risk_kind, "confirmed_ban_or_race");
    assert_eq!(sum_404.action_hint, "clean_both");
    assert!(rep_404.score_result.score <= 55);

    // C7c: A 已过 Portal + 无归属封禁缓存 -> 保留环境封禁残留保护（<=55，不点名 A）
    let mut cache_unattr = cache_a_clear.clone();
    mark_cache_unattributed_ban_residue(&mut cache_unattr);
    let rep_unattr = build_account_audit_report_with_known(make_base_local(), Some(&cache_unattr), &rt, &HashMap::new());
    let sum_unattr = rep_unattr.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_unattr.cleared_portal_orgs, vec![ORG_A.to_string()]);
    assert!(sum_unattr.unattributed_ban_residue);
    assert_eq!(sum_unattr.risk_kind, "env_ban_residue");
    assert!(rep_unattr.score_result.score <= 55 && rep_unattr.score_result.score > 15);

    // C7d: A 已过 Portal + CLI 失效凭据 -> 保留 CLI 失效告警与 -8 扣分（100 - 8 + 10 = 102 < 110）
    let mut loc_cli = make_base_local();
    loc_cli.credentials.exists = true;
    loc_cli.credentials.is_expired = Some(true);
    let rep_cli = build_account_audit_report_with_known(loc_cli, Some(&cache_a_clear), &rt, &HashMap::new());
    let sum_cli = rep_cli.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_cli.cleared_portal_orgs, vec![ORG_A.to_string()]);
    assert_eq!(rep_cli.topology.hygiene_state, AccountHygieneState::SingleSurfaceStaleOrPolluted);
    assert_eq!(sum_cli.risk_kind, "mix_or_stale");
    assert_eq!(sum_cli.action_hint, "clean_cli");
    assert!(rep_cli.score_result.score < rep_cli.score_result.max_score);
    assert!(rep_cli.score_result.deductions.iter().any(|d| d.delta == -8));
    assert!(rep_cli.pending_issue_count >= 1);
}

#[test]
fn preflight_single_account_lock_aligns_portal_pending_and_env_residue_without_ban_mixup() {
    let mut known = HashMap::new();
    known.insert(
        ORG_A.to_string(),
        KnownAccountMeta {
            org_prefix8: ORG_A.into(),
            email_masked: Some(DEMO_EMAIL_MASKED.into()),
            plan: Some("Pro".into()),
            source: "CLI".into(),
            updated_at_ms: NOW_MS,
        },
    );

    // 1. 缺云端证据 + 单号仅有本地 Portal 待复核 -> Warn + 显式「身份验证待复核」、不混写封禁、零 orgId
    let mut local_portal = LocalAccountAudit::default();
    local_portal.desktop.org_id_prefixes = vec![ORG_A.into()];
    local_portal.desktop.latest_active_org_prefix = Some(ORG_A.into());
    local_portal.desktop.portal_verify_hits = 1;
    local_portal.desktop.portal_org_prefixes = vec![ORG_A.into()];
    local_portal.all_observed_org_prefixes = vec![ORG_A.into()];
    let audit_portal = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into()],
        restricted_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    let (item_p, multi_p, _) = crate::preflight::evaluate_single_account_lock(
        &audit_portal,
        &local_portal,
        &known,
        None,
    );
    assert!(!multi_p);
    assert_eq!(item_p.status, crate::CheckStatus::Warn);
    assert!(item_p.summary.contains("身份验证待复核"), "got: {}", item_p.summary);
    assert!(!item_p.summary.contains("封禁"), "不应混写封禁: {}", item_p.summary);
    assert!(!item_p.summary.contains(ORG_A), "控制台严禁暴露 orgId");

    // 2. 单号仅无归属环境封禁残留 -> Warn + 环境封禁残留提醒，不点名当前号
    let mut local_env = LocalAccountAudit::default();
    local_env.desktop.org_id_prefixes = vec![ORG_A.into()];
    local_env.desktop.latest_active_org_prefix = Some(ORG_A.into());
    local_env.desktop.account_banned_hits = 1;
    local_env.desktop.unattributed_ban_hits = 1;
    local_env.all_observed_org_prefixes = vec![ORG_A.into()];
    let audit_clean = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    let (item_e, multi_e, _) = crate::preflight::evaluate_single_account_lock(
        &audit_clean,
        &local_env,
        &known,
        None,
    );
    assert!(!multi_e);
    assert_eq!(item_e.status, crate::CheckStatus::Warn);
    assert!(item_e.summary.contains("环境封禁残留提醒"), "got: {}", item_e.summary);
    assert!(!item_e.summary.contains(DEMO_EMAIL_MASKED), "不得点名当前号");

    // 3. 单号实锤日志封禁 -> Fail + multi_conflict = true
    let mut local_ban = LocalAccountAudit::default();
    local_ban.desktop.org_id_prefixes = vec![ORG_A.into()];
    local_ban.desktop.latest_active_org_prefix = Some(ORG_A.into());
    local_ban.desktop.account_banned_hits = 1;
    local_ban.desktop.banned_org_hits.insert(ORG_A.into(), NOW_MS - 1_000);
    local_ban.all_observed_org_prefixes = vec![ORG_A.into()];
    let (item_b, multi_b, _) = crate::preflight::evaluate_single_account_lock(
        &audit_portal,
        &local_ban,
        &known,
        None,
    );
    assert!(multi_b);
    assert_eq!(item_b.status, crate::CheckStatus::Fail);
    assert!(item_b.summary.contains("封禁"), "got: {}", item_b.summary);
}

#[test]
fn redteam_p0_1_unattributed_portal_never_dropped_in_multi_org_or_same_account_multi_org() {
    let dir = tempdir().unwrap();
    let rt = green_runtime();
    let org_b_full = "9999bbbb-aaaa-4bbb-8ccc-111122223333";
    let main_log = format!(
        "2026-12-27T08:00:00Z [info] session orgId={ORG_A_FULL} accountId=acct1111-aaaa-4bbb-8ccc-111122223333\n\
         2026-12-27T08:30:00Z [info] session orgId={org_b_full} accountId=acct1111-aaaa-4bbb-8ccc-111122223333\n"
    );
    // 无行内 orgId 的实锤 Portal 命中
    let web_log = "2026-12-27T09:00:00Z [warn] redirect https://portal.anthropic.com/verify\n";
    let ctx = write_synced_sandbox(dir.path(), &main_log, Some(web_log));
    let local = local_scan::scan_local_profile_at(&ctx, NOW_MS);
    assert_eq!(local.all_observed_org_prefixes.len(), 2);
    assert_eq!(local.desktop.unattributed_portal_hits, 1);
    assert!(local.desktop.unattributed_portal_latest_at_ms.is_some());

    let cache_ok = make_cache(Some(ORG_A), NOW_MS - 60_000, make_cloud_snap(Some(ORG_A), NOW_MS - 60_000));
    let rep = build_account_audit_report_with_known(local, Some(&cache_ok), &rt, &HashMap::new());
    let sum = rep.topology.evidence_summary.as_ref().unwrap();
    assert!(sum.unattributed_portal_pending, "多观测组织无行内 orgId 实锤 Portal 绝不可丢弃");
    assert_eq!(rep.topology.hygiene_state, AccountHygieneState::HighRiskBanContamination);
    assert_eq!(sum.risk_kind, "portal_pending");
    assert_eq!(sum.action_hint, "reverify_portal");
    assert!(rep.score_result.score <= 35, "score={}", rep.score_result.score);
    assert!(rep.has_danger_issue);
    assert!(rep.pending_issue_count >= 1);
}

#[test]
fn redteam_p1_1_single_org_newer_unattributed_portal_never_cleared_by_older_cloud_clear() {
    let dir = tempdir().unwrap();
    let rt = green_runtime();
    // T1=08:00 带 org Portal, T2=09:00 云端 clear, T3=09:30 无 org 新 Portal
    let t2_clear_ms: i64 = 1_798_362_000_000; // 2026-12-27T09:00:00Z
    let ctx_ts = write_synced_sandbox(
        dir.path(),
        &format!("2026-12-27T09:40:00Z [info] ready orgId={ORG_A_FULL}\n"),
        Some(&format!(
            "2026-12-27T08:00:00Z [warn] nav https://portal.anthropic.com/verify?org={ORG_A_FULL}\n\
             2026-12-27T09:30:00Z [warn] nav https://portal.anthropic.com/verify\n"
        )),
    );
    let local_ts = local_scan::scan_local_profile_at(&ctx_ts, NOW_MS);
    assert_eq!(local_ts.desktop.unattributed_portal_hits, 1);
    let cache_t2 = make_cache(Some(ORG_A), t2_clear_ms, make_cloud_snap(Some(ORG_A), t2_clear_ms));
    let rep_ts = build_account_audit_report_with_known(local_ts, Some(&cache_t2), &rt, &HashMap::new());
    let sum_ts = rep_ts.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_ts.pending_portal_orgs, vec![ORG_A.to_string()]);
    assert!(sum_ts.cleared_portal_orgs.is_empty());
    assert_eq!(sum_ts.risk_kind, "portal_pending");
    assert!(rep_ts.score_result.score <= 35);
    assert_eq!(rep_ts.score_result.max_score, 100);

    // 变体 B：T3 无 org 新 Portal 且缺失时间戳 -> 同样绝不被 T2 clear 洗白
    for gap in [0, 7, 8, 9] {
        let filler = "no-ts\n".repeat(gap);
        let dir_nots = tempdir().unwrap();
        let ctx_nots = write_synced_sandbox(
            dir_nots.path(),
            &format!("2026-12-27T09:40:00Z [info] ready orgId={ORG_A_FULL}\n"),
            Some(&format!(
                "2026-12-27T08:00:00Z [warn] nav https://portal.anthropic.com/verify?org={ORG_A_FULL}\n\
                 {filler}\
                 [warn] redirect https://portal.anthropic.com/verify\n"
            )),
        );
        let local_nots = local_scan::scan_local_profile_at(&ctx_nots, NOW_MS);
        assert!(local_nots.desktop.portal_has_unparsed_ts);
        let rep_nots = build_account_audit_report_with_known(local_nots, Some(&cache_t2), &rt, &HashMap::new());
        assert_eq!(rep_nots.topology.evidence_summary.as_ref().unwrap().risk_kind, "portal_pending");
        assert!(rep_nots.score_result.score <= 35);
    }
}

#[test]
fn redteam_p0_2_withpersona_classifier_immune_to_unrelated_js_and_completed_words() {
    let must_block = [
        format!("[renderer.js:412] content-script: login completed, \"email_verified\":true, redirect https://inquiry.withpersona.com/verify?inquiry-id=inq_123&org={ORG_A_FULL}"),
        format!("[app.mjs:88] script: login completed, \"email_verified\":true, open https://withpersona.com/verify?org={ORG_A_FULL}"),
        "[renderer.js:12] content-script: login completed, \"email_verified\":true, withpersona challenge required".to_string(),
    ];
    for line in &must_block {
        let cls = log_line_classifier::classify_claude_log_line(line);
        assert!(!cls.verify_confirmed_tags.is_empty(), "真实 Persona 阻断被误降级: {line}");
        assert!(!cls.is_weak_persona_clue, "真实阻断不应标弱线索: {line}");
    }

    let must_weak = [
        "2026-12-26T10:00:00Z [info] load https://cdn.withpersona.com/dist/sdk.mjs?v=4",
        "2026-12-26T10:00:01Z [info] Content-Security-Policy: script-src 'self' https://withpersona.com",
        "2026-12-26T10:00:02Z [info] withpersona {\"kyc_status\":\"verified\"}",
        "2026-12-26T10:00:03Z [info] withpersona {\"persona_kyc\":false}",
    ];
    for line in &must_weak {
        let cls = log_line_classifier::classify_claude_log_line(line);
        assert!(cls.verify_confirmed_tags.is_empty(), "无害静态/已完成上下文不应误报阻断: {line}");
        assert!(cls.is_weak_persona_clue, "应归为弱线索: {line}");
    }
}

#[test]
fn redteam_p0_3_confirmed_ban_org_never_downgraded_to_portal_pending() {
    let mut local = LocalAccountAudit::default();
    local.desktop.org_id_prefixes = vec![ORG_A.into()];
    local.desktop.latest_active_org_prefix = Some(ORG_A.into());
    local.desktop.portal_verify_hits = 1;
    local.desktop.portal_org_prefixes = vec![ORG_A.into()];
    local.all_observed_org_prefixes = vec![ORG_A.into()];

    // 1. evaluate_topology_local_only：ORG_B 不在 portal_org_prefixes，即使本地有 portal_verify_hits 也绝不降为 portal_pending
    let topo = effective_evidence::evaluate_topology_local_only(
        &local,
        &[ORG_B.into()],
        0,
        &HashMap::new(),
    );
    let sum = topo.evidence_summary.as_ref().unwrap();
    assert_eq!(sum.risk_kind, "confirmed_ban_or_race");
    assert_eq!(sum.action_hint, "clean_both");

    // 2. watchdog 分离 banned_org_ids / portal_org_ids + preflight 联动
    let audit_split = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into()],
        restricted_org_ids: vec![ORG_A.into(), ORG_B.into()],
        banned_org_ids: vec![ORG_B.into()],
        portal_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    let (item, multi, _) = crate::preflight::evaluate_single_account_lock(
        &audit_split,
        &local,
        &HashMap::new(),
        None,
    );
    assert!(multi);
    assert_eq!(item.status, crate::CheckStatus::Fail);
    assert!(item.summary.contains("封禁"), "got: {}", item.summary);
}

#[test]
fn redteam_p1_2_ban_latched_primary_alignment_and_unscoped_latched_consistency() {
    let rt = green_runtime();

    // 2a: 本地 desktop/cli 均空，但云端快照与 bound_org_prefix8 均为 ORG_A 且 #ban_latched -> final_bound_org_matches_primary 命中
    let mut snap_a = make_cloud_snap(Some(ORG_A), NOW_MS - 1_000);
    snap_a.is_banned = true;
    snap_a.chat_available = false;
    let mut cache_a = make_cache(Some(ORG_A), NOW_MS - 1_000, snap_a);
    mark_cache_ban_latched(&mut cache_a);
    let rep_a = build_account_audit_report_with_known(
        LocalAccountAudit { scanned_at_ms: NOW_MS, ..Default::default() },
        Some(&cache_a),
        &rt,
        &HashMap::new(),
    );
    let sum_a = rep_a.topology.evidence_summary.as_ref().unwrap();
    assert_eq!(sum_a.latched_exact_ban_orgs, vec![ORG_A.to_string()]);
    assert_eq!(sum_a.risk_kind, "confirmed_ban_or_race");
    assert!(rep_a.score_result.score <= 15);

    // 2b: #ban_latched 且 bound_org_prefix8 == None 且 primary_org == None -> 绝不出现总分<=15但拓扑绿灯 CleanEmpty
    let mut snap_none = make_cloud_snap(None, NOW_MS - 1_000);
    snap_none.is_banned = true;
    snap_none.chat_available = false;
    let mut cache_none = make_cache(None, NOW_MS - 1_000, snap_none);
    mark_cache_ban_latched(&mut cache_none);
    let rep_none = build_account_audit_report_with_known(
        LocalAccountAudit { scanned_at_ms: NOW_MS, ..Default::default() },
        Some(&cache_none),
        &rt,
        &HashMap::new(),
    );
    let sum_none = rep_none.topology.evidence_summary.as_ref().unwrap();
    assert!(sum_none.unscoped_latched_ban);
    assert_eq!(rep_none.topology.hygiene_state, AccountHygieneState::HighRiskBanContamination);
    assert_eq!(sum_none.risk_kind, "confirmed_ban_or_race");
    assert_eq!(sum_none.action_hint, "clean_both");
    assert!(rep_none.topology.headline.contains("历史封禁缓存（未绑定组织）"));
    assert!(rep_none.score_result.score <= 15);
}

#[test]
fn redteam_p1_3_and_p1_4_confirm_guard_rejects_portal_and_env_residue_and_danger_aligns() {
    let rt = green_runtime();
    let known = HashMap::new();

    // P1-3a: portal_pending 禁止确认放行
    let mut loc_portal = LocalAccountAudit::default();
    loc_portal.desktop.org_id_prefixes = vec![ORG_A.into()];
    loc_portal.desktop.latest_active_org_prefix = Some(ORG_A.into());
    loc_portal.desktop.portal_verify_hits = 1;
    loc_portal.desktop.portal_org_prefixes = vec![ORG_A.into()];
    loc_portal.all_observed_org_prefixes = vec![ORG_A.into()];
    let audit_p = crate::watchdog::AccountLogAudit {
        unique_org_ids: vec![ORG_A.into()],
        restricted_org_ids: vec![ORG_A.into()],
        portal_org_ids: vec![ORG_A.into()],
        ..Default::default()
    };
    let (item_p, multi_p, _) =
        crate::preflight::evaluate_single_account_lock(&audit_p, &loc_portal, &known, None);
    let err_p = crate::preflight::validate_single_account_confirm_allowed(
        &audit_p, &loc_portal, &known, &item_p, multi_p,
    )
    .unwrap_err();
    assert!(err_p.contains("身份验证待复核"), "got: {err_p}");

    // P1-3b + P1-4: 仅 env_ban_residue 禁止确认放行，且账户审计报告 has_danger_issue == false（与 warn 卡片对齐）
    let mut loc_env = LocalAccountAudit { scanned_at_ms: NOW_MS, ..Default::default() };
    loc_env.desktop.org_id_prefixes = vec![ORG_A.into()];
    loc_env.desktop.latest_active_org_prefix = Some(ORG_A.into());
    loc_env.claude_json.org_uuid_prefix8 = Some(ORG_A.into());
    loc_env.desktop.account_banned_hits = 1;
    loc_env.desktop.unattributed_ban_hits = 1;
    loc_env.all_observed_org_prefixes = vec![ORG_A.into()];
    let audit_e = crate::watchdog::AccountLogAudit { unique_org_ids: vec![ORG_A.into()], ..Default::default() };
    let (item_e, multi_e, _) =
        crate::preflight::evaluate_single_account_lock(&audit_e, &loc_env, &known, None);
    let err_e = crate::preflight::validate_single_account_confirm_allowed(
        &audit_e, &loc_env, &known, &item_e, multi_e,
    )
    .unwrap_err();
    assert!(err_e.contains("环境封禁残留"), "got: {err_e}");

    let rep_env = build_account_audit_report_with_known(loc_env, None, &rt, &known);
    assert_eq!(rep_env.topology.evidence_summary.as_ref().unwrap().risk_kind, "env_ban_residue");
    assert!(rep_env.score_result.score <= 55);
    assert!(rep_env.pending_issue_count >= 1);
    assert!(!rep_env.has_danger_issue, "仅 env_ban_residue 不应标红 has_danger_issue");

    // 正常单号待确认 -> 放行
    let mut loc_ok = LocalAccountAudit::default();
    loc_ok.desktop.org_id_prefixes = vec![ORG_A.into()];
    loc_ok.desktop.latest_active_org_prefix = Some(ORG_A.into());
    loc_ok.all_observed_org_prefixes = vec![ORG_A.into()];
    let (item_ok, multi_ok, _) =
        crate::preflight::evaluate_single_account_lock(&audit_e, &loc_ok, &known, None);
    assert!(crate::preflight::validate_single_account_confirm_allowed(
        &audit_e, &loc_ok, &known, &item_ok, multi_ok,
    ).is_ok());
}

include!("effective_evidence_tests_persona.rs");
}
