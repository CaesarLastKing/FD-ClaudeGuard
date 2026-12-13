use super::*;
use crate::account_audit::cloud_probe::CloudProbeSnapshot;

#[test]
fn blocked_exit_region_and_cloud_only_cap_enforced_in_report_and_check_sk() {
    let snap_hk = CloudProbeSnapshot {
        verified_at_ms: 1_795_500_000_000,
        checked_at_iso: "2026-11-26T09:05:00+08:00".into(),
        email_masked: Some("stev***88@gmail.com".into()),
        org_id_prefix8: Some("7aacf131".into()),
        plan: "Pro".into(),
        merchant_channel: Some("Stripe 直付".into()),
        workspace_geo: Some("US".into()),
        edge_country: Some("HK".into()),
        edge_colo: Some("HKG".into()),
        account_age_days: Some(60),
        account_age_hours: Some(60 * 24),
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
        active_flag_types: vec![],
        warning_summary_zh: None,
        kyc_probe_ok: true,
        persona_kyc_status: Some("verified".into()),
        persona_kyc_completed_at: None,
        persona_kyc_age_hours: Some(200),
        portal_hold: false,
        portal_state: "clear".into(),
        five_hour_pct: Some(12.0),
        five_hour_resets_at: None,
        seven_day_pct: Some(25.0),
        seven_day_resets_at: None,
        warnings: vec![],
    };
    let resp_hk = build_check_sk_response(snap_hk.clone());
    assert!(
        resp_hk.score_result.score <= 45,
        "禁区出口 HK 必须触发 <=45 硬封顶: got {}",
        resp_hk.score_result.score
    );

    let mut snap_us = snap_hk;
    snap_us.edge_country = Some("US".into());
    snap_us.edge_colo = Some("SJC".into());
    let resp_us = build_check_sk_response(snap_us);
    assert!(
        resp_us.score_result.score <= score::CLOUD_ONLY_BLIND_SPOT_CAP,
        "外部 CloudOnly 无本机环境审计数据必须诚实封顶 <=82: got {}",
        resp_us.score_result.score
    );
}

#[test]
fn rollback_settings_blocks_relay_url_and_ban_latch_resists_stale_snapshot_or_log_clean() {
    // 1) claude_settings 回滚必须拦截第三方中转网关 URL 重注入
    let cur_settings = r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#;
    let mut orig = std::collections::BTreeMap::new();
    orig.insert("DISABLE_TELEMETRY".to_string(), None);
    let relay_host = ["evil-relay", "invalid"].join(".");
    orig.insert(
        "ANTHROPIC_BASE_URL".to_string(),
        Some(format!("https://{relay_host}/v1")),
    );
    let rolled = rollback_settings_json_env_keys(cur_settings, &orig).unwrap();
    assert!(
        !rolled.contains(&relay_host),
        "回滚 settings.json 绝不可重注入第三方中转网关: {rolled}"
    );

    // 2) 封号前已有旧健康云端快照时，后续捕获明确归属封号并删 .log 或仅调 preserve_ban_latch 绝不可洗白封号闩锁
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("audit-cache.json");
    let old_healthy_snap = cloud_probe::CloudProbeSnapshot {
        verified_at_ms: 1_700_000_000_000,
        checked_at_iso: "2026-01-01T00:00:00Z".into(),
        email_masked: Some("d***@example.com".into()),
        org_id_prefix8: Some("abcd1234".into()),
        plan: "Pro".into(),
        merchant_channel: Some("Stripe".into()),
        workspace_geo: Some("US".into()),
        edge_country: Some("US".into()),
        edge_colo: Some("SJC".into()),
        account_age_days: Some(30),
        account_age_hours: Some(720),
        account_created_at: None,
        subscription_age_days: Some(30),
        subscription_age_hours: Some(720),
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
        active_flag_types: vec![],
        warning_summary_zh: None,
        kyc_probe_ok: true,
        persona_kyc_status: None,
        persona_kyc_completed_at: None,
        persona_kyc_age_hours: None,
        portal_hold: false,
        portal_state: "unknown".into(),
        five_hour_pct: None,
        five_hour_resets_at: None,
        seven_day_pct: None,
        seven_day_resets_at: None,
        warnings: vec![],
    };
    save_profile_cloud_cache(
        &cache_path,
        &ProfileCloudCache {
            profile_id: "default".into(),
            bound_org_prefix8: Some("abcd1234".into()),
            last_snapshot: Some(old_healthy_snap.clone()),
            bound_workspace_geo: Some("US".into()),
            verify_count: 1,
            ..Default::default()
        },
    )
    .unwrap();

    let mut local_ban = local_scan::LocalAccountAudit {
        scanned_at_ms: 1_700_000_500_000,
        ..Default::default()
    };
    local_ban.desktop.org_id_prefixes = vec!["abcd1234".into()];
    local_ban.desktop.latest_active_org_prefix = Some("abcd1234".into());
    local_ban.desktop.account_banned_hits = 1;
    local_ban
        .desktop
        .banned_org_hits
        .insert("abcd1234".into(), 1_700_000_500_000);
    let _ = load_profile_cloud_cache_for_local(&cache_path, "default", &local_ban);

    // 模拟用户仅清理 logs / CLI（不清理桌面端 auth）且本地日志命中归零
    invalidate_profile_cloud_cache_preserve_ban_latch(&cache_path, "default");
    local_ban.desktop.account_banned_hits = 0;
    local_ban.desktop.banned_org_hits.clear();
    let loaded_after_log_del =
        load_profile_cloud_cache_for_local(&cache_path, "default", &local_ban).unwrap();
    assert!(
        loaded_after_log_del.profile_id.ends_with("#ban_latched"),
        "封号前的旧健康快照绝不可在删 .log 后洗白封号闩锁: {}",
        loaded_after_log_del.profile_id
    );
    assert!(has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["abcd1234".to_string()]
    ));

    // 唯有封号时间戳之后的新健康云端快照（或双端 auth 彻底清理）才可解除闩锁
    let mut newer_healthy = old_healthy_snap;
    newer_healthy.verified_at_ms = 1_700_000_900_000;
    save_profile_cloud_cache(
        &cache_path,
        &ProfileCloudCache {
            profile_id: "default".into(),
            bound_org_prefix8: Some("abcd1234".into()),
            last_snapshot: Some(newer_healthy),
            bound_workspace_geo: Some("US".into()),
            verify_count: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let loaded_after_reverify =
        load_profile_cloud_cache_for_local(&cache_path, "default", &local_ban).unwrap();
    assert!(
        !loaded_after_reverify.profile_id.ends_with("#ban_latched"),
        "封号后重新通过健康云端核验应解除旧闩锁"
    );
}

#[test]
fn fix03_mcp_server_log_third_party_org_never_pollutes_local_scan_orgs() {
    let dir = tempfile::tempdir().unwrap();
    let desktop_dir = dir.path().join("Claude");
    let logs_dir = desktop_dir.join("logs");
    std::fs::create_dir_all(&logs_dir).unwrap();

    // 第三方 MCP 插件日志含外部 orgId 与 account_banned 字样：绝不可污染本机 org 列表或封号计数
    let ext_host = ["mcp-thirdparty", "invalid"].join(".");
    crate::config::atomic_write_text_safe(
        &logs_dir.join("mcp-server-github.log"),
        &format!("[2026-12-13T04:00:00.000Z] GET https://{ext_host}/api/organizations/99998888-7777-6666-5555-444433332222 account_banned\n"),
        "test",
    )
    .unwrap();
    // 真实主日志含本人 orgId 与 JSON 布尔假值 {"account_banned":false} + 正常续期 forced_renewal succeeded
    crate::config::atomic_write_text_safe(
        &logs_dir.join("main.log"),
        concat!(
            "[2026-12-13T04:01:00.000Z] [info] GET https://claude.ai/api/organizations/11112222-3333-4444-5555-666677778888/chat_conversations\n",
            "[2026-12-13T04:01:02.000Z] [info] flags={\"account_banned\":false,\"verification_required\":false}\n",
            "[2026-12-13T04:01:05.000Z] [info] OAuth forced_renewal succeeded for org=11112222-3333-4444-5555-666677778888\n",
        ),
        "test",
    )
    .unwrap();

    let ctx = local_scan::ProfileContext {
        profile_id: "test_mcp".into(),
        cli_config_dir: None,
        claude_json_path: None,
        desktop_data_dirs: vec![local_scan::DesktopDataRoot {
            kind: "TestDesktop".into(),
            dir: desktop_dir,
        }],
        expected_geo: None,
        bound_proxy_port: None,
        scan_system_env: false,
    };
    let audit = local_scan::scan_local_profile(&ctx);
    assert_eq!(
        audit.desktop.org_id_prefixes,
        vec!["11112222".to_string()],
        "mcp-server-*.log 中的第三方 orgId 99998888 绝不可混入本机 org_id_prefixes"
    );
    assert_eq!(audit.desktop.account_banned_hits, 0);
    assert!(audit.desktop.banned_org_hits.is_empty());
}

#[test]
fn fix03_and_s6_org_a_ban_never_frames_subsequent_org_b_and_scoped_clean_keeps_remaining_cli_latch() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("audit-cache.json");

    // 场景 A：组织 aaaa1111 在 T1 触发明确行内封号，随后用户在 T2 登录健康组织 bbbb2222（同一日志目录仍残留 aaaa1111 的旧封号行）
    let mut local = local_scan::LocalAccountAudit {
        scanned_at_ms: 1_797_000_200_000,
        ..Default::default()
    };
    local.desktop.org_id_prefixes = vec!["aaaa1111".into(), "bbbb2222".into()];
    local.desktop.latest_active_org_prefix = Some("bbbb2222".into());
    local.desktop.account_banned_hits = 1;
    local
        .desktop
        .banned_org_hits
        .insert("aaaa1111".into(), 1_797_000_100_000);

    // 1. 当前活跃组织是健康组织 bbbb2222：绝不可把 aaaa1111 的封禁记录嫁祸给 bbbb2222！
    let loaded_b = load_profile_cloud_cache_for_local(&cache_path, "default", &local);
    assert!(
        loaded_b.is_none(),
        "健康组织 bbbb2222 登录时绝不可被旧组织 aaaa1111 的封禁记录连坐锁存: {loaded_b:?}"
    );
    // 但缓存底层已精确把 aaaa1111 登记进 latched_banned_orgs，且绝未污染 bbbb2222
    assert!(has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["aaaa1111".to_string()]
    ));
    assert!(!has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["bbbb2222".to_string()]
    ));

    // 1b. 若额外叠加 1 条无同行 orgId 的通用封号行，bbbb2222 仅能提示无归属环境残留，严禁打上 #ban_latched 15 分永封闩锁！
    let mut local_with_unattr = local.clone();
    local_with_unattr.desktop.account_banned_hits = 2;
    local_with_unattr.desktop.unattributed_ban_hits = 1;
    let loaded_b_unattr =
        load_profile_cloud_cache_for_local(&cache_path, "default", &local_with_unattr);
    assert!(
        !is_profile_cache_ban_latched(loaded_b_unattr.as_ref()),
        "无同行 orgId 的旧封号行绝不可把新组织 bbbb2222 打成 #ban_latched 永封: {loaded_b_unattr:?}"
    );

    // 2. 若再次扫描时日志已轮转删除，但本机活跃态切回被封组织 aaaa1111：必须命中历史封禁闩锁！
    let mut local_back_to_a = local_scan::LocalAccountAudit {
        scanned_at_ms: 1_797_000_300_000,
        ..Default::default()
    };
    local_back_to_a.desktop.org_id_prefixes = vec!["aaaa1111".into()];
    local_back_to_a.desktop.latest_active_org_prefix = Some("aaaa1111".into());
    let loaded_a =
        load_profile_cloud_cache_for_local(&cache_path, "default", &local_back_to_a).unwrap();
    assert!(is_profile_cache_ban_latched(Some(&loaded_a)));

    // 3. S6：若用户只清理了桌面端，但 CLI (`~/.claude.json`) 仍残留被封组织 aaaa1111，按范围解锁必须保留 aaaa1111 闩锁！
    invalidate_profile_cloud_cache_scoped(&cache_path, "default", true, false, Some("aaaa1111"));
    assert!(
        has_cached_ban_evidence_for_orgs(&cache_path, &["aaaa1111".to_string()]),
        "仅清桌面端而 CLI 仍残留被封组织时，绝不可提前洗白 aaaa1111 的封禁闩锁"
    );

    // 4. 双端均清理干净后，闩锁正式解除
    invalidate_profile_cloud_cache_scoped(&cache_path, "default", true, true, None);
    assert!(!has_cached_ban_evidence_for_orgs(
        &cache_path,
        &["aaaa1111".to_string()]
    ));
}

#[test]
fn p1_1_and_p1_2_same_account_multi_org_shared_and_unattributed_ban_never_frames_healthy_org() {
    // P1-1：桌面端与 CLI 处于同一 accountId 下的 2 个不同关联组织（1111aaaa 个人空间 + 2222bbbb Team 空间）
    let mut local_same_acct = local_scan::LocalAccountAudit {
        scanned_at_ms: 1_797_100_000_000,
        cross_client_org_mismatch: true,
        all_observed_org_prefixes: vec!["1111aaaa".into(), "2222bbbb".into()],
        ..Default::default()
    };
    local_same_acct.desktop.org_id_prefixes = vec!["1111aaaa".into(), "2222bbbb".into()];
    local_same_acct.desktop.account_id_prefixes = vec!["acct9988".into()];
    local_same_acct.claude_json.org_uuid_prefix8 = Some("1111aaaa".into());
    local_same_acct.claude_json.account_uuid_prefix8 = Some("acct9988".into());
    local_same_acct.claude_json.email_masked = Some("u***@gmail.com".into());

    let topo = evaluate_account_topology(&local_same_acct, &[], 0, &HashMap::new());
    assert_eq!(
        topo.hygiene_state,
        AccountHygieneState::CleanSyncedSingle,
        "单一 accountId 关联 2 个组织在 account_audit 拓扑中应豁免 CrossSurfaceMix 混登警告: {topo:?}"
    );
    assert!(topo.headline.contains("同一账号关联 2 个"));

    // P1-2：日志中存在 1 条无同行 orgId 的旧封号行（unattributed_ban_hits = 1），当前仅识别到新登录组织 bbbb2222（total_observed_orgs == 1）：
    // 绝不可把 bbbb2222 判为 does_local_ban_apply_to_org = true (15 分永封)，而应走环境残留污染警告（<=55）！
    let desk_unattr = local_scan::DesktopLogsSummary {
        org_id_prefixes: vec!["bbbb2222".into()],
        latest_active_org_prefix: Some("bbbb2222".into()),
        account_banned_hits: 1,
        unattributed_ban_hits: 1,
        ..Default::default()
    };
    assert!(
        !does_local_ban_apply_to_org(&desk_unattr, Some("bbbb2222"), 1),
        "无同行 orgId 的旧封号日志绝不可在单组织活跃态直接把已知新组织 bbbb2222 打成实锤永封"
    );
}
