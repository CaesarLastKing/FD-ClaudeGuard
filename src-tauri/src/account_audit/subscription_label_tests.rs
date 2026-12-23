use super::*;
use crate::account_audit::cloud_probe::{assemble_cloud_snapshot, RawHttpResponse};
use crate::account_audit::local_scan::{ClaudeJsonSummary, DesktopLogsSummary, LocalAccountAudit};
use crate::account_audit::{
    build_account_audit_report_with_known, load_org_cloud_cache, load_profile_cloud_cache,
    ProfileCloudCache, RuntimeGuardContext,
};
use serde_json::json;
use std::collections::HashMap;

fn ok_json(val: Value) -> RawHttpResponse {
    RawHttpResponse {
        ok: true,
        status_code: 200,
        cf_blocked: false,
        network_error: false,
        cf_ray: Some("8a1234567890-SJC".into()),
        retry_after_secs: None,
        data: Some(val),
        error_message: None,
    }
}

fn assemble_with_sub(sub_json: Value) -> CloudProbeSnapshot {
    let orgs = ok_json(json!([
        {
            "uuid": "bce33885-1111-4222-8333-444455556666",
            "capabilities": ["chat", "claude_pro"],
            "rate_limit_tier": "default_claude_pro",
            "billing_type": "stripe_subscription",
            "created_at": "2025-01-15T00:00:00Z"
        }
    ]));
    let acct = ok_json(json!({
        "email_address": "tester@example.com",
        "created_at": "2025-01-10T00:00:00Z",
        "memberships": []
    }));
    let sub = ok_json(sub_json);
    let usage = ok_json(json!({}));
    let chat = ok_json(json!([]));
    let kyc = ok_json(json!({ "status": "not_required" }));
    let now_ms = DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
        .unwrap()
        .timestamp_millis();

    assemble_cloud_snapshot(
        &orgs,
        Some(&acct),
        Some(&kyc),
        Some(&usage),
        Some(&chat),
        Some(&sub),
        None,
        None,
        true,
        now_ms,
    )
    .expect("assemble_cloud_snapshot 应成功")
}

#[test]
fn assemble_cloud_snapshot_respects_end_date_priority_and_kind() {
    // 完整优先级链：next_charge_at > next_charge_date > plan_ending_at > plan_ending_before > current_period_end > ends_at > renewal_date
    let s1 = assemble_with_sub(json!({
        "current_period_start": "2026-12-01T10:00:00Z",
        "next_charge_at": "2027-01-01T10:00:00Z",
        "next_charge_date": "2027-01-02T10:00:00Z",
        "plan_ending_at": "2027-01-03T10:00:00Z",
        "plan_ending_before": "2027-01-04T10:00:00Z",
        "current_period_end": "2027-01-05T10:00:00Z",
        "ends_at": "2027-01-06T10:00:00Z",
        "renewal_date": "2027-01-07T10:00:00Z"
    }));
    assert_eq!(s1.subscription_ends_at.as_deref(), Some("2027-01-01"));
    assert_eq!(
        s1.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE)
    );
    assert_eq!(
        s1.subscription_created_at_source.as_deref(),
        Some(SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD)
    );

    let s2 = assemble_with_sub(json!({
        "next_charge_at": null,
        "next_charge_date": "2027-01-02T10:00:00Z",
        "plan_ending_at": "2027-01-03T10:00:00Z"
    }));
    assert_eq!(s2.subscription_ends_at.as_deref(), Some("2027-01-02"));
    assert_eq!(
        s2.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE)
    );
    assert_eq!(s2.subscription_created_at_source, None);

    let s3 = assemble_with_sub(json!({
        "next_charge_at": null,
        "next_charge_date": "",
        "plan_ending_at": "2027-01-03T10:00:00Z",
        "plan_ending_before": "2027-01-04T10:00:00Z"
    }));
    assert_eq!(s3.subscription_ends_at.as_deref(), Some("2027-01-03"));
    assert_eq!(
        s3.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
    );

    let s4 = assemble_with_sub(json!({
        "plan_ending_at": null,
        "plan_ending_before": "2027-01-04T10:00:00Z",
        "current_period_end": "2027-01-05T10:00:00Z"
    }));
    assert_eq!(s4.subscription_ends_at.as_deref(), Some("2027-01-04"));
    assert_eq!(
        s4.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
    );

    let s5 = assemble_with_sub(json!({
        "current_period_end": "2027-01-05T10:00:00Z",
        "ends_at": "2027-01-06T10:00:00Z"
    }));
    assert_eq!(s5.subscription_ends_at.as_deref(), Some("2027-01-05"));
    assert_eq!(
        s5.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
    );

    let s6 = assemble_with_sub(json!({
        "ends_at": "2027-01-06T10:00:00Z",
        "renewal_date": "2027-01-07T10:00:00Z"
    }));
    assert_eq!(s6.subscription_ends_at.as_deref(), Some("2027-01-06"));
    assert_eq!(
        s6.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
    );

    let s7 = assemble_with_sub(json!({
        "renewal_date": "2027-01-07T10:00:00Z"
    }));
    assert_eq!(s7.subscription_ends_at.as_deref(), Some("2027-01-07"));
    assert_eq!(
        s7.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
    );

    // 脏占位串（如 "N/A" / "pending"）不得短路吞掉低优先级合法日期
    let s_dirty = assemble_with_sub(json!({
        "next_charge_at": "N/A",
        "next_charge_date": "pending",
        "current_period_end": "2027-02-18T00:00:00Z"
    }));
    assert_eq!(s_dirty.subscription_ends_at.as_deref(), Some("2027-02-18"));
    assert_eq!(
        s_dirty.subscription_ends_at_kind.as_deref(),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING)
    );
}

#[test]
fn assemble_cloud_snapshot_clears_end_date_for_free_plan() {
    let orgs = ok_json(json!([
        {
            "uuid": "bce33885-1111-4222-8333-444455556666",
            "capabilities": ["chat"],
            "billing_type": "none",
            "created_at": "2025-01-15T00:00:00Z"
        }
    ]));
    let acct = ok_json(json!({
        "email_address": "free@example.com",
        "created_at": "2025-01-10T00:00:00Z",
        "memberships": []
    }));
    let sub = ok_json(json!({
        "current_period_start": "2026-09-01T00:00:00Z",
        "current_period_end": "2026-10-01T00:00:00Z"
    }));
    let now_ms = DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
        .unwrap()
        .timestamp_millis();
    let snap = assemble_cloud_snapshot(
        &orgs,
        Some(&acct),
        Some(&ok_json(json!({ "status": "not_required" }))),
        Some(&ok_json(json!({}))),
        Some(&ok_json(json!([]))),
        Some(&sub),
        None,
        None,
        true,
        now_ms,
    )
    .expect("Free 账号组装应成功");
    assert_eq!(snap.plan, "Free");
    assert_eq!(snap.subscription_created_at, None);
    assert_eq!(snap.subscription_created_at_source, None);
    assert_eq!(snap.subscription_ends_at, None);
    assert_eq!(snap.subscription_ends_at_kind, None);
}

#[test]
fn assemble_cloud_snapshot_returns_none_when_all_dates_null_and_never_falls_back_to_org_created_at()
{
    let snap = assemble_with_sub(json!({
        "current_period_start": null,
        "start_date": null,
        "created_at": null,
        "next_charge_at": null,
        "next_charge_date": null,
        "plan_ending_at": null,
        "plan_ending_before": null,
        "current_period_end": null,
        "ends_at": null,
        "renewal_date": null
    }));
    assert_eq!(snap.subscription_ends_at, None);
    assert_eq!(snap.subscription_ends_at_kind, None);
    assert_eq!(snap.subscription_created_at, None);
    assert_eq!(snap.subscription_created_at_source, None);
    assert_eq!(snap.subscription_age_hours, None);
    assert_eq!(snap.subscription_age_days, None);
    assert_eq!(
        snap.account_created_at.as_deref(),
        Some("2025-01-10T00:00:00Z")
    );
}

fn make_cloud_snap(
    merchant_channel: &str,
    sub_created_at: Option<&str>,
    sub_ends_at: Option<&str>,
    sub_ends_at_kind: Option<&str>,
    now_ms: i64,
) -> CloudProbeSnapshot {
    CloudProbeSnapshot {
        verified_at_ms: now_ms - 60_000,
        checked_at_iso: "2026-12-10T00:00:00Z".into(),
        email_masked: Some("test***@example.com".into()),
        org_id_prefix8: Some("bce33885".into()),
        plan: "Pro".into(),
        merchant_channel: Some(merchant_channel.into()),
        workspace_geo: Some("US".into()),
        edge_country: Some("US".into()),
        edge_colo: Some("SJC".into()),
        account_age_days: Some(120),
        account_age_hours: Some(120 * 24),
        account_created_at: Some("2026-08-12T00:00:00Z".into()),
        subscription_age_days: sub_created_at.map(|_| 15),
        subscription_age_hours: sub_created_at.map(|_| 15 * 24),
        subscription_created_at: sub_created_at.map(str::to_string),
        subscription_created_at_source: sub_created_at
            .map(|_| SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD.to_string()),
        subscription_ends_at: sub_ends_at.map(str::to_string),
        subscription_ends_at_kind: sub_ends_at_kind.map(str::to_string),
        chat_available: true,
        chat_probe_state: "ok".into(),
        is_banned: false,
        appeals_redirect_enabled: false,
        has_monitoring_notice: false,
        active_flag_types: Vec::new(),
        warning_summary_zh: None,
        persona_kyc_status: Some("not_required".into()),
        kyc_probe_ok: true,
        persona_kyc_completed_at: None,
        persona_kyc_age_hours: None,
        portal_hold: false,
        portal_state: "clear".into(),
        five_hour_pct: Some(10.0),
        five_hour_resets_at: None,
        seven_day_pct: Some(20.0),
        seven_day_resets_at: None,
        warnings: Vec::new(),
    }
}

fn make_local_with_cli_old_sub(now_ms: i64) -> LocalAccountAudit {
    LocalAccountAudit {
        scanned_at_ms: now_ms,
        claude_json: ClaudeJsonSummary {
            exists: true,
            org_uuid_prefix8: Some("bce33885".into()),
            email_masked: Some("test***@example.com".into()),
            plan_label: Some("Pro".into()),
            subscription_created_at: Some("2026-06-01T00:00:00Z".into()),
            subscription_age_days: Some(192),
            subscription_age_hours: Some(192 * 24),
            account_created_at: Some("2026-01-01T00:00:00Z".into()),
            account_age_days: Some(343),
            account_age_hours: Some(343 * 24),
            ..Default::default()
        },
        desktop: DesktopLogsSummary {
            org_id_prefixes: vec!["bce33885".into()],
            latest_active_org_prefix: Some("bce33885".into()),
            detected_plan: Some("Pro".into()),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn make_cache(snap: CloudProbeSnapshot) -> ProfileCloudCache {
    ProfileCloudCache {
        profile_id: "default".into(),
        verify_count: 1,
        bound_workspace_geo: snap.workspace_geo.clone(),
        bound_org_prefix8: snap.org_id_prefix8.clone(),
        last_verified_at_ms: Some(snap.verified_at_ms),
        last_snapshot: Some(snap),
    }
}

fn make_runtime() -> RuntimeGuardContext {
    RuntimeGuardContext {
        exit_country: Some("US".into()),
        exit_colo: Some("SJC".into()),
        ..Default::default()
    }
}

#[test]
fn store_managed_iap_labels_and_cli_sub_isolation() {
    let now_ms = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
        .unwrap()
        .timestamp_millis();
    let known = HashMap::new();
    let rt = make_runtime();

    let cache_apple = make_cache(make_cloud_snap("Apple 内购", None, None, None, now_ms));
    let rep_apple = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        Some(&cache_apple),
        &rt,
        &known,
    );
    assert_eq!(rep_apple.subscription_renew_label, "周期见 App Store");
    assert_eq!(rep_apple.subscription_age_days, None);
    assert_eq!(rep_apple.subscription_age_hours, None);

    let cache_google = make_cache(make_cloud_snap("Google Play", None, None, None, now_ms));
    let rep_google = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        Some(&cache_google),
        &rt,
        &known,
    );
    assert_eq!(rep_google.subscription_renew_label, "周期见 Google Play");
    assert_eq!(rep_google.subscription_age_days, None);

    let cache_stripe = make_cache(make_cloud_snap("Stripe 直付", None, None, None, now_ms));
    let rep_stripe = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        Some(&cache_stripe),
        &rt,
        &known,
    );
    assert_eq!(rep_stripe.subscription_renew_label, "续费日未知");
    assert_eq!(rep_stripe.subscription_age_days, None);

    let s_resub = assemble_with_sub(json!({
        "created_at": "2026-10-17T08:00:00Z",
        "start_date": "2026-10-17T08:00:00Z",
        "current_period_start": null,
        "next_charge_at": null,
        "plan_ending_at": null
    }));
    assert_eq!(s_resub.subscription_created_at, None);
    assert_eq!(s_resub.subscription_created_at_source, None);
    assert_eq!(s_resub.subscription_age_days, None);
    assert_eq!(s_resub.subscription_ends_at, None);

    let cache_apple_end = make_cache(make_cloud_snap(
        "Apple 内购",
        None,
        Some("2027-01-15T08:30:00Z"),
        Some(SUBSCRIPTION_DATE_KIND_PLAN_ENDING),
        now_ms,
    ));
    let rep_apple_end = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        Some(&cache_apple_end),
        &rt,
        &known,
    );
    assert_eq!(rep_apple_end.subscription_renew_label, "到期 2027-01-15");
    assert!(!rep_apple_end.subscription_renew_is_estimated);
    assert_eq!(rep_apple_end.subscription_age_days, None);

    let cache_next_charge = make_cache(make_cloud_snap(
        "Stripe 直付",
        Some("2026-11-25T00:00:00Z"),
        Some("2027-01-25T15:45:00Z"),
        Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE),
        now_ms,
    ));
    let rep_next_charge = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        Some(&cache_next_charge),
        &rt,
        &known,
    );
    assert_eq!(
        rep_next_charge.subscription_renew_label,
        "下次扣款 2027-01-25"
    );
    assert!(!rep_next_charge.subscription_renew_is_estimated);
    assert_eq!(rep_next_charge.subscription_age_days, Some(15));
    assert!(!rep_next_charge.in_pay_window);
}

#[test]
fn p2_01_v054_legacy_disk_cache_without_source_clears_old_sub_start_while_preserving_valid_fields()
{
    let now_ms = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
        .unwrap()
        .timestamp_millis();
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("account-audit-cache.json");

    // 构造模拟 v0.5.4 落盘的磁盘 JSON：含源自 start_date/created_at 的旧 subscriptionCreatedAt 与派生天数，
    // 但缺失 subscriptionCreatedAtSource 字段！
    let v_at = now_ms - 3_600_000;
    let legacy_snap_raw = format!(
        r#"{{
            "verifiedAtMs": {v_at},
            "checkedAtIso": "2026-12-10T11:00:00Z",
            "emailMasked": "leg***@example.com",
            "orgIdPrefix8": "bce33885",
            "plan": "Pro",
            "merchantChannel": "Stripe 直付",
            "workspaceGeo": "US",
            "edgeCountry": "US",
            "edgeColo": "SJC",
            "accountAgeDays": 180,
            "accountAgeHours": 4320,
            "accountCreatedAt": "2026-06-13T12:00:00Z",
            "subscriptionAgeDays": 85,
            "subscriptionAgeHours": 2040,
            "subscriptionCreatedAt": "2026-09-16T12:00:00Z",
            "chatAvailable": true,
            "chatProbeState": "ok",
            "isBanned": false,
            "appealsRedirectEnabled": false,
            "hasMonitoringNotice": false,
            "activeFlagTypes": [],
            "personaKycStatus": "verified",
            "kycProbeOk": true,
            "personaKycCompletedAt": "2026-07-01T00:00:00Z",
            "personaKycAgeHours": 3800,
            "portalHold": false,
            "portalState": "clear",
            "fiveHourPct": 34.0,
            "sevenDayPct": 58.0,
            "warnings": []
        }}"#
    );
    let mut legacy_snap_with_ends: Value = serde_json::from_str(&legacy_snap_raw).unwrap();
    let legacy_snap_no_ends = legacy_snap_with_ends.clone();
    legacy_snap_with_ends["subscriptionEndsAt"] = json!("2027-01-16");
    legacy_snap_with_ends["subscriptionEndsAtKind"] = json!("next_charge");

    let legacy_v054_json = json!({
        "version": 2,
        "profiles": {
            "default": {
                "profileId": "default",
                "verifyCount": 3,
                "boundWorkspaceGeo": "US",
                "boundOrgPrefix8": "bce33885",
                "lastVerifiedAtMs": now_ms - 3_600_000,
                "lastSnapshot": legacy_snap_with_ends
            }
        },
        "orgSnapshots": {
            "bce33885": {
                "profileId": "default",
                "verifyCount": 3,
                "boundWorkspaceGeo": "US",
                "boundOrgPrefix8": "bce33885",
                "lastVerifiedAtMs": now_ms - 3_600_000,
                "lastSnapshot": legacy_snap_no_ends
            }
        }
    });
    crate::config::atomic_write_text_safe(
        &cache_path,
        &serde_json::to_string(&legacy_v054_json).unwrap(),
        "写入测试缓存失败",
    )
    .unwrap();

    // 1. 磁盘缓存加载入口验证：旧无 source 的 subscriptionCreatedAt 与 ageDays/Hours 被精准清空，其余字段完好保留
    let loaded = load_profile_cloud_cache(&cache_path, "default").expect("应能加载 v0.5.4 缓存");
    let snap = loaded.last_snapshot.as_ref().expect("应含 last_snapshot");
    assert_eq!(snap.subscription_created_at, None);
    assert_eq!(snap.subscription_created_at_source, None);
    assert_eq!(snap.subscription_age_days, None);
    assert_eq!(snap.subscription_age_hours, None);
    assert_eq!(snap.plan, "Pro");
    assert_eq!(snap.merchant_channel.as_deref(), Some("Stripe 直付"));
    assert_eq!(snap.email_masked.as_deref(), Some("leg***@example.com"));
    assert_eq!(snap.account_age_days, Some(180));
    assert_eq!(snap.persona_kyc_status.as_deref(), Some("verified"));
    assert_eq!(snap.five_hour_pct, Some(34.0));
    assert_eq!(snap.seven_day_pct, Some(58.0));
    assert_eq!(snap.subscription_ends_at.as_deref(), Some("2027-01-16"));

    // 2. org_snapshots 无 subscriptionEndsAt 的历史条目生成报告验证：绝不误显 85 天历史首次订阅时长或推算预计续费 ~MM-DD
    let org_loaded = load_org_cloud_cache(&cache_path, "bce33885").expect("应能加载 org 缓存");
    let rep = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        Some(&org_loaded),
        &make_runtime(),
        &HashMap::new(),
    );
    assert_eq!(
        rep.subscription_age_days, None,
        "v0.5.4 无 source 历史缓存不得误显历史首次订阅天数"
    );
    assert_eq!(rep.subscription_age_hours, None);
    assert_eq!(
        rep.subscription_renew_label, "续费日未知",
        "无官方到期/扣款日时不得用历史首次订阅日推算预计续费 ~MM-DD"
    );
    assert_eq!(rep.email_masked, "leg***@example.com");
    assert_eq!(
        rep.cloud_snapshot.as_ref().and_then(|s| s.account_age_days),
        Some(180)
    );
    assert_eq!(
        rep.cloud_snapshot
            .as_ref()
            .and_then(|s| s.persona_kyc_status.as_deref()),
        Some("verified")
    );
    assert_eq!(rep.quota.five_hour_pct, Some(34));
    assert_eq!(rep.quota.seven_day_pct, Some(58));

    // 3. 正例对照：直接传入内存未清洗但带合法 source="current_period_start" 的新快照，当期时长完整保留
    let mut fresh_snap = make_cloud_snap(
        "Stripe 直付",
        Some("2026-11-25T12:00:00Z"),
        Some("2026-12-25"),
        Some(SUBSCRIPTION_DATE_KIND_NEXT_CHARGE),
        now_ms,
    );
    sanitize_legacy_cloud_snapshot_subscription_cycle(&mut fresh_snap);
    assert_eq!(
        fresh_snap.subscription_created_at.as_deref(),
        Some("2026-11-25T12:00:00Z")
    );
    assert_eq!(fresh_snap.subscription_age_days, Some(15));
}

#[test]
fn p2_b_historical_audit_report_sanitization_clears_old_cli_sub_and_preserves_real_local_upgrade() {
    use crate::account_audit::{load_account_history_report, upsert_account_history_from_report};

    let now_ms = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
        .unwrap()
        .timestamp_millis();
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("account-audit-cache.json");

    // 用例 1：cloud_snapshot == None 的旧版 CLI 历史归档（误存了本地 ~/.claude.json 首次订阅 50 天），
    // 重新从磁盘加载历史归档报告时必须清空顶层 subscription_age_days / hours，严禁残留 50 天！
    let mut old_cli_rep = build_account_audit_report_with_known(
        make_local_with_cli_old_sub(now_ms),
        None,
        &make_runtime(),
        &HashMap::new(),
    );
    old_cli_rep.org_id_prefix8 = Some("1111aaaa".into());
    old_cli_rep.cloud_snapshot = None;
    old_cli_rep.subscription_age_days = Some(50);
    old_cli_rep.subscription_age_hours = Some(50 * 24);
    upsert_account_history_from_report(&cache_path, &old_cli_rep).unwrap();

    let loaded_cli_hist =
        load_account_history_report(&cache_path, "1111aaaa").expect("应加载旧 CLI 历史归档");
    assert!(loaded_cli_hist.cloud_snapshot.is_none());
    assert_eq!(
        loaded_cli_hist.subscription_age_days, None,
        "cloud_snapshot == None 的旧 CLI 首次订阅日历史归档必须清空顶层订阅天数"
    );
    assert_eq!(loaded_cli_hist.subscription_age_hours, None);

    // 用例 2：v0.5.5 内购/云端已核验无 current_period_start，但本机存在同号真实 2 小时前升级跃迁的历史归档：
    // 清洗后必须保留真实 2 小时 / 0 天时长，与 in_pay_window = true 严格自洽！
    let mut local_upgraded = make_local_with_cli_old_sub(now_ms);
    local_upgraded.claude_json.org_uuid_prefix8 = Some("2222bbbb".into());
    local_upgraded.desktop.org_id_prefixes = vec!["2222bbbb".into()];
    local_upgraded.desktop.latest_active_org_prefix = Some("2222bbbb".into());
    local_upgraded.desktop.detected_plan = Some("Pro".into());
    local_upgraded.desktop.inferred_paid_upgrade_at_ms = Some(now_ms - 2 * 3_600_000);
    local_upgraded.desktop.inferred_upgrade_org_prefix8 = Some("2222bbbb".into());

    let mut snap_iap = make_cloud_snap("Apple 内购", None, None, None, now_ms);
    snap_iap.org_id_prefix8 = Some("2222bbbb".into());
    let cache_iap = make_cache(snap_iap);
    let rep_iap_upgrade = build_account_audit_report_with_known(
        local_upgraded,
        Some(&cache_iap),
        &make_runtime(),
        &HashMap::new(),
    );
    assert!(rep_iap_upgrade.in_pay_window);
    assert_eq!(rep_iap_upgrade.subscription_age_hours, Some(2));
    assert_eq!(rep_iap_upgrade.subscription_age_days, Some(0));

    upsert_account_history_from_report(&cache_path, &rep_iap_upgrade).unwrap();
    let loaded_iap_hist =
        load_account_history_report(&cache_path, "2222bbbb").expect("应加载本机升级历史归档");
    assert!(loaded_iap_hist.in_pay_window);
    assert_eq!(
        loaded_iap_hist.subscription_age_hours,
        Some(2),
        "同号真实本机升级跃迁的历史归档时长不得被误抹"
    );
    assert_eq!(loaded_iap_hist.subscription_age_days, Some(0));

    // 用例 3（跨端异号反例）：CLI 主号归档（cross_client_org_mismatch && primary_source == "cli"）遇桌面副号升级跃迁，绝不误保旧天数
    let mut mismatch_rep = old_cli_rep.clone();
    mismatch_rep.org_id_prefix8 = Some("3333cccc".into());
    mismatch_rep.primary_source = "cli".into();
    mismatch_rep.local.cross_client_org_mismatch = true;
    mismatch_rep.local.desktop.inferred_paid_upgrade_at_ms = Some(now_ms - 2 * 3_600_000);
    mismatch_rep.local.desktop.inferred_upgrade_org_prefix8 = None;
    mismatch_rep.subscription_age_days = Some(50);
    mismatch_rep.subscription_age_hours = Some(1200);
    sanitize_historical_audit_report_subscription_cycle(&mut mismatch_rep);
    assert_eq!(mismatch_rep.subscription_age_days, None);
    assert_eq!(mismatch_rep.subscription_age_hours, None);
}
