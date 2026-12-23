//! FDtools v0.5.28 域 D（账户审计）回归测试套件（D1 ~ D12）。
//!
//! 所有测试均基于纯函数或 `tempfile::tempdir()` 合成样本，严禁读取真实凭据、会话或宿主机配置。

#[cfg(test)]
mod tests {
use super::super::audit_guards::{
    apply_claude_privacy_env_fix_with_capture, apply_partial_probe_blind_spot_cap,
    build_cross_account_local_mirror, disable_statusline_bridge_with_paths,
    enable_statusline_bridge_with_capture, format_restore_endpoint_result,
    merge_unknown_probe_fields_from_prev, resolve_local_free_downgrade_for_cloud_paid,
    restore_settings_endpoint_and_collect_residuals, restore_settings_endpoint_with_capture,
    run_after_strict_baseline,
};
use super::super::cloud_probe::{
    assemble_cloud_snapshot, CloudProbeErrorCode, CloudProbeOptions, CloudProbeSnapshot,
    RawHttpResponse,
};
use super::super::local_scan::{
    extract_safe_host, scan_desktop_logs_at, scan_offline_jsonl_behavior, CachedUsageSummary,
    DesktopDataRoot, LocalAccountAudit, ProfileContext,
};
use super::super::orca_quota::probe_orca_claude_usage_from_dir;
use super::super::probe_policy::{
    apply_cooldown_after_error, check_and_record_deadline, parse_retry_after_header,
};
use super::super::scan_helpers::{scan_local_profile_for_hud_at, BoundedLruCache};
use super::super::statusline_bridge::{
    patch_settings_json_statusline_bridge, StatusLineChainConfig,
};
use super::super::{
    build_account_audit_report_with_known, build_quota_summary,
    persist_cloud_snapshot_and_history_for_org, save_profile_cloud_cache, ProfileCloudCache,
    RuntimeGuardContext,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn healthy_runtime() -> RuntimeGuardContext {
    RuntimeGuardContext {
        clash_online: true,
        clash_port: 7897,
        tun_online: true,
        group_rules_ok: true,
        fake_ip_dns_ok: true,
        auto_kill_switch_enabled: true,
        exit_country: Some("US".into()),
        exit_colo: Some("SJC".into()),
        exit_ip_risk_level: Some("clean".into()),
        ..Default::default()
    }
}

fn synthetic_cloud_snap(org: &str, plan: &str, verified_at_ms: i64) -> CloudProbeSnapshot {
    CloudProbeSnapshot {
        verified_at_ms,
        checked_at_iso: DateTime::<Utc>::from_timestamp_millis(verified_at_ms)
            .expect("valid ts")
            .to_rfc3339(),
        email_masked: Some("acct***01@example.com".into()),
        org_id_prefix8: Some(org.into()),
        plan: plan.into(),
        merchant_channel: Some("Stripe".into()),
        workspace_geo: Some("US".into()),
        edge_country: Some("US".into()),
        edge_colo: Some("SJC".into()),
        account_age_days: Some(90),
        account_age_hours: Some(90 * 24),
        account_created_at: None,
        subscription_age_days: Some(30),
        subscription_age_hours: Some(30 * 24),
        subscription_created_at: None,
        subscription_created_at_source: None,
        subscription_ends_at: None,
        subscription_ends_at_kind: None,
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
        five_hour_pct: Some(12.0),
        five_hour_resets_at: None,
        seven_day_pct: Some(25.0),
        seven_day_resets_at: None,
        warnings: Vec::new(),
    }
}

/// D1（P1）：桌面登 A、核验 B 时，镜像保留机器级风险（反代/混登/断连/隐私）且隔离 A 的封号/套餐/额度
#[test]
fn d1_cross_account_mirror_keeps_machine_risks_and_isolates_account_a() {
    let dir = tempdir().expect("tempdir");
    let cache_path = dir.path().join("cache.json");
    let now_ms = 1_798_000_000_000i64;

    let mut local_a = LocalAccountAudit {
        profile_id: "default".into(),
        scanned_at_ms: now_ms,
        ..Default::default()
    };
    local_a.desktop.latest_active_org_prefix = Some("aaaa1111".into());
    local_a.desktop.org_id_prefixes = vec!["aaaa1111".into()];
    // A 号专属：封号 + Max 20x 套餐 + 91% 额度
    local_a.desktop.account_banned_hits = 1;
    local_a.desktop.banned_org_hits.insert("aaaa1111".into(), now_ms - 10_000);
    local_a.desktop.detected_plan = Some("Max 20x".into());
    local_a.desktop.detected_plan_at_ms = Some(now_ms - 5_000);
    local_a.desktop.cached_usage = Some(CachedUsageSummary {
        fetched_at_ms: Some(now_ms - 2_000),
        org_prefix8: Some("aaaa1111".into()),
        five_hour_pct: Some(91.0),
        ..Default::default()
    });
    // 机器级信号：反代端点 + 断连 Cookie 403 + CLI 隐私缺失 + 遥测残留
    local_a.hygiene.cli_installed = true;
    local_a.hygiene.settings_non_official_endpoint = Some("relay.evil.test".into());
    local_a.hygiene.privacy_missing_keys = vec!["DISABLE_TELEMETRY".into()];
    local_a.hygiene.telemetry_total_bytes = 2048;
    local_a.desktop.cookie_403_hits = 2;
    local_a.desktop.disconnect_hits = 3;
    local_a.claude_json.exists = true;
    local_a.claude_json.org_uuid_prefix8 = Some("aaaa1111".into());
    local_a.claude_json.plan_label = Some("Max 20x".into());
    local_a.all_observed_org_prefixes = vec!["aaaa1111".into()];

    let mut snap_b = synthetic_cloud_snap("bbbb2222", "Pro", now_ms);
    snap_b.five_hour_pct = Some(15.0);
    snap_b.seven_day_pct = Some(30.0);

    let mirror = build_cross_account_local_mirror(&local_a, "bbbb2222", now_ms);
    assert_eq!(mirror.hygiene.settings_non_official_endpoint.as_deref(), Some("relay.evil.test"));
    assert_eq!(mirror.desktop.cookie_403_hits, 2);
    assert_eq!(mirror.desktop.account_banned_hits, 0, "A 号封号不得串到 B");
    assert!(mirror.desktop.cached_usage.is_none(), "A 号额度不得串到 B");

    let (_, report_b) = persist_cloud_snapshot_and_history_for_org(
        &cache_path,
        "default",
        &snap_b,
        &local_a,
        &healthy_runtime(),
        false,
    );
    assert_eq!(report_b.org_id_prefix8.as_deref(), Some("bbbb2222"));
    assert_eq!(report_b.plan, "Pro", "B 套餐不得被 A 的 Max 20x 污染");
    assert_eq!(report_b.quota.five_hour_pct, Some(15), "B 额度不得被 A 的 91% 污染");
    assert!(
        report_b.score_result.score <= 60,
        "保留本机反代/断连/混登后 B 分数不得虚高，实际={}",
        report_b.score_result.score
    );
    assert!(
        report_b
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "non_official_endpoint"),
        "本机反代端点扣分必须保留"
    );
    assert!(
        report_b
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "disconnect_cookie_403"),
        "本机断连 Cookie 403 风险必须保留"
    );
    assert!(
        report_b
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "telemetry_env_missing" || d.id == "telemetry_dir_nonempty"),
        "本机 CLI 与隐私降噪风险必须保留"
    );
    assert!(
        !report_b
            .score_result
            .deductions
            .iter()
            .any(|d| d.id == "fatal_account_banned"),
        "A 号封号绝不可触发 B 的致命封号锁死"
    );
}

/// D2（P1）：JSON 429 归 RateLimited 且尊重 Retry-After；5xx 不清零冷却；仅 network_error 释放；子接口 429 停止后续请求
#[test]
fn d2_json_429_and_5xx_cooldown_and_sub_endpoint_short_circuit() {
    let now_utc = DateTime::parse_from_rfc3339("2026-12-22T00:00:00Z")
        .expect("utc")
        .with_timezone(&Utc);
    assert_eq!(parse_retry_after_header(Some("120"), now_utc), Some(120));
    assert_eq!(
        parse_retry_after_header(Some("Tue, 22 Dec 2026 00:02:30 GMT"), now_utc),
        Some(150)
    );

    // 1. /api/organizations JSON 429 + Retry-After=120 -> RateLimited 且 retry_after_secs=120
    let resp_429 = RawHttpResponse {
        ok: false,
        status_code: 429,
        cf_blocked: false,
        network_error: false,
        retry_after_secs: Some(120),
        data: Some(json!({"error": {"type": "rate_limit_error"}})),
        ..Default::default()
    };
    let err_429 = assemble_cloud_snapshot(&resp_429, None, None, None, None, None, None, None, true, 1_798_000_000_000)
        .expect_err("429 必须报错");
    assert_eq!(err_429.code, CloudProbeErrorCode::RateLimited);
    assert_eq!(err_429.http_status, 429);
    assert_eq!(err_429.retry_after_secs, Some(120));

    // 2. 冷却策略：429 延长至 120s；5xx 不清零；仅 network_error 释放冷却
    let mut map = HashMap::new();
    let t0 = Instant::now();
    check_and_record_deadline(&mut map, "fp-429", t0, 60).expect("首次放行");
    apply_cooldown_after_error(&mut map, "fp-429", &err_429, false, t0, 60, 25);
    let block_after_70s = check_and_record_deadline(&mut map, "fp-429", t0 + Duration::from_secs(70), 60)
        .expect_err("Retry-After=120s 时 70s 内仍应处于冷却中");
    assert_eq!(block_after_70s.code, CloudProbeErrorCode::RateLimited);
    assert!(block_after_70s.retry_after_secs.unwrap_or(0) >= 49);

    let resp_500 = RawHttpResponse {
        ok: false,
        status_code: 500,
        network_error: false,
        ..Default::default()
    };
    let err_500 = assemble_cloud_snapshot(&resp_500, None, None, None, None, None, None, None, true, 1_798_000_000_000)
        .expect_err("500 必须报错");
    assert_eq!(err_500.code, CloudProbeErrorCode::ProxyOrUpstreamFailed);
    assert!(err_500.message.contains("冷却"), "5xx 提示文案应与保留冷却行为一致");

    check_and_record_deadline(&mut map, "fp-500", t0, 60).expect("首次放行");
    apply_cooldown_after_error(&mut map, "fp-500", &err_500, false, t0, 60, 25);
    assert!(
        check_and_record_deadline(&mut map, "fp-500", t0 + Duration::from_secs(5), 60).is_err(),
        "5xx 绝不得清零冷却锁"
    );

    check_and_record_deadline(&mut map, "fp-net", t0, 60).expect("首次放行");
    apply_cooldown_after_error(&mut map, "fp-net", &err_500, true, t0, 60, 25);
    assert!(
        check_and_record_deadline(&mut map, "fp-net", t0 + Duration::from_secs(1), 60).is_ok(),
        "仅 network_error 允许立即释放冷却"
    );
}

/// D2（P1 端到端回环验证）：任一子接口返回 JSON 429 时立即停止后续所有子接口请求并返回 RateLimited
#[tokio::test]
async fn d2_sub_endpoint_429_stops_following_requests() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let paths_hit: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hit_clone = Arc::clone(&paths_hit);

    let server = std::thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = match stream.read(&mut buf) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            if let Ok(mut g) = hit_clone.lock() {
                g.push(path.clone());
            }
            let resp = if path == "/api/organizations" {
                let body = r#"[{"uuid":"a1b2c3d4-0000-0000-0000-000000000000","capabilities":["chat","claude_pro"],"billing_type":"stripe_subscription"}]"#;
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
            } else if path == "/api/account" {
                let body = r#"{"email_address":"demo@example.com"}"#;
                format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
            } else {
                let body = r#"{"error":{"type":"rate_limit_error"}}"#;
                format!("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 95\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body)
            };
            if stream.write_all(resp.as_bytes()).is_err() {
                break;
            }
            if path.contains("kyc_status") {
                break;
            }
        }
    });

    let res = super::super::cloud_probe::probe_session_key_readonly(
        "sk-ant-sid01-SubEndpoint429ShortCircuitTestToken998877",
        CloudProbeOptions {
            proxy_url: None,
            expected_org_prefix8: None,
            base_url: Some(format!("http://{addr}")),
            timeout_secs: Some(5),
            bypass_cooldown: true,
        },
    )
    .await;
    if server.join().is_err() {
        panic!("mock server thread panicked");
    }

    let err = res.expect_err("子接口 429 必须报错返回 RateLimited");
    assert_eq!(err.code, CloudProbeErrorCode::RateLimited);
    assert_eq!(err.retry_after_secs, Some(95));
    let hits = paths_hit.lock().expect("lock").clone();
    assert_eq!(hits.len(), 3, "命中 kyc_status 429 后应立即停手，实际请求={hits:?}");
    assert!(!hits.iter().any(|p| p.contains("/usage") || p.contains("chat_conversations")));
}

/// D3：KYC / 对话域探针未知时，既不洗白上次已知受限状态，也不按完整核验放行满分
#[test]
fn d3_unknown_kyc_or_chat_preserves_prev_restriction_and_caps_blind_spot() {
    let now_ms = 1_798_000_000_000i64;
    let mut prev_snap = synthetic_cloud_snap("cccc3333", "Pro", now_ms - 3_600_000);
    prev_snap.persona_kyc_status = Some("pending".into());
    prev_snap.kyc_probe_ok = true;
    prev_snap.chat_available = false;
    prev_snap.chat_probe_state = "restricted".into();
    let prev_cache = ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: Some("cccc3333".into()),
        verify_count: 1,
        last_verified_at_ms: Some(now_ms - 3_600_000),
        last_snapshot: Some(prev_snap),
    };

    // 新探测中 KYC 与对话域均波动为 unknown
    let mut next_snap = synthetic_cloud_snap("cccc3333", "Pro", now_ms);
    next_snap.kyc_probe_ok = false;
    next_snap.persona_kyc_status = None;
    next_snap.chat_available = true;
    next_snap.chat_probe_state = "unknown".into();

    merge_unknown_probe_fields_from_prev(&mut next_snap, Some(&prev_cache));
    assert_eq!(next_snap.persona_kyc_status.as_deref(), Some("pending"), "未知 KYC 不得洗白旧 pending");
    assert!(!next_snap.chat_available && next_snap.chat_probe_state == "restricted", "未知对话探针不得洗白旧 restricted");
    assert!(next_snap.warnings.len() >= 2, "沿用旧受限状态必须在 warnings 中明确标明");

    // 无历史受限记录但本次 KYC 或对话域探针未知时，按盲区封顶 ≤ 76 分（不按完整核验拿 100 分）
    let mut blind_snap = synthetic_cloud_snap("dddd4444", "Pro", now_ms);
    blind_snap.kyc_probe_ok = false;
    blind_snap.persona_kyc_status = None;
    blind_snap.chat_probe_state = "unknown".into();
    let blind_cache = ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: Some("dddd4444".into()),
        verify_count: 1,
        last_verified_at_ms: Some(now_ms),
        last_snapshot: Some(blind_snap.clone()),
    };
    let mut local = LocalAccountAudit {
        profile_id: "default".into(),
        scanned_at_ms: now_ms,
        ..Default::default()
    };
    local.desktop.latest_active_org_prefix = Some("dddd4444".into());
    local.desktop.org_id_prefixes = vec!["dddd4444".into()];
    let report = build_account_audit_report_with_known(local, Some(&blind_cache), &healthy_runtime(), &HashMap::new());
    assert!(report.score_result.score <= 76, "探针盲区必须封顶 76，实际={}", report.score_result.score);
    assert!(report.score_result.deductions.iter().any(|d| d.id == "partial_cloud_probe_blind_spot_cap"));

    // 验证纯函数兜底也会取消 110 护城河并封顶 76
    let mut sr = report.score_result.clone();
    sr.score = 100;
    sr.max_score = 110;
    sr.level = "safe".into();
    apply_partial_probe_blind_spot_cap(&mut sr, Some(&blind_snap), true, false);
    assert_eq!(sr.score, 76);
    assert_eq!(sr.max_score, 100);
    assert_eq!(sr.level, "watch");
}

/// D4：覆盖 LESSONS 第 2 条 4 条跃迁（Free→付费 / 付费→降级 / 异常→重登消解 / 纯桌面无 CLI）且空 u:{} 不单独降级
#[test]
fn d4_plan_transitions_cover_upgrade_downgrade_relogin_and_desktop_only() {
    let now_ms = 1_798_000_000_000i64;
    let old_cloud_ms = now_ms - 86_400_000;

    // 1. 付费 → 降级 Free（纯桌面无 CLI，桌面日志显式 signed-in plan (free) 晚于旧 Pro 快照）
    let pro_snap = synthetic_cloud_snap("eeee5555", "Pro", old_cloud_ms);
    let mut desktop_only_free = LocalAccountAudit {
        profile_id: "default".into(),
        scanned_at_ms: now_ms,
        ..Default::default()
    };
    desktop_only_free.desktop.latest_active_org_prefix = Some("eeee5555".into());
    desktop_only_free.desktop.org_id_prefixes = vec!["eeee5555".into()];
    desktop_only_free.desktop.detected_plan = Some("Free".into());
    desktop_only_free.desktop.detected_plan_at_ms = Some(old_cloud_ms + 3_600_000);
    assert!(resolve_local_free_downgrade_for_cloud_paid(&desktop_only_free, Some(&pro_snap), false).is_some());

    let pro_cache = ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: Some("eeee5555".into()),
        verify_count: 1,
        last_verified_at_ms: Some(old_cloud_ms),
        last_snapshot: Some(pro_snap.clone()),
    };
    let downgraded_report = build_account_audit_report_with_known(
        desktop_only_free,
        Some(&pro_cache),
        &healthy_runtime(),
        &HashMap::new(),
    );
    assert_eq!(downgraded_report.plan, "Free", "新于云端快照的本地 Free 证据必须覆盖旧 Pro");
    assert_eq!(downgraded_report.quota.five_hour_pct, None, "降级 Free 后不得残留旧付费额度");

    // 2. 反向：仅空 u:{}（无显式 Free 日志与 CLI Free）绝不能单独当作降级证据
    let mut empty_usage_only = LocalAccountAudit {
        profile_id: "default".into(),
        scanned_at_ms: now_ms,
        ..Default::default()
    };
    empty_usage_only.desktop.latest_active_org_prefix = Some("eeee5555".into());
    empty_usage_only.desktop.org_id_prefixes = vec!["eeee5555".into()];
    empty_usage_only.desktop.cached_usage = None;
    assert!(
        resolve_local_free_downgrade_for_cloud_paid(&empty_usage_only, Some(&pro_snap), false).is_none(),
        "空 u:{{}} 或缺失用量不能单独当作降级证据"
    );

    // 3. Free → 付费 跃迁正常生效
    let free_snap = synthetic_cloud_snap("eeee5555", "Free", old_cloud_ms);
    let free_cache = ProfileCloudCache {
        last_snapshot: Some(free_snap),
        ..pro_cache.clone()
    };
    let mut upgraded_local = LocalAccountAudit {
        profile_id: "default".into(),
        scanned_at_ms: now_ms,
        ..Default::default()
    };
    upgraded_local.desktop.latest_active_org_prefix = Some("eeee5555".into());
    upgraded_local.desktop.org_id_prefixes = vec!["eeee5555".into()];
    upgraded_local.desktop.detected_plan = Some("Pro".into());
    upgraded_local.desktop.detected_plan_at_ms = Some(old_cloud_ms + 7_200_000);
    let upgraded_report = build_account_audit_report_with_known(
        upgraded_local,
        Some(&free_cache),
        &healthy_runtime(),
        &HashMap::new(),
    );
    assert_eq!(upgraded_report.plan, "Pro");

    // 4. 异常 → 重登消解（1006 断连 30s 内 authenticated 自动消解）
    let dir = tempdir().expect("tempdir");
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).expect("mkdir");
    fs::write(
        logs.join("main.log"),
        "2026-12-22 10:00:00 [remote-tools-device] socket closed: 1006\n\
         2026-12-22 10:00:10 [remote-tools-device] authenticated\n",
    )
    .expect("write log");
    let scan_now = DateTime::parse_from_rfc3339("2026-12-22T12:00:00Z")
        .expect("ts")
        .timestamp_millis();
    let d_logs = scan_desktop_logs_at(
        &[DesktopDataRoot { kind: "Test".into(), dir: dir.path().to_path_buf() }],
        scan_now,
    );
    assert_eq!(d_logs.disconnect_hits, 0, "30s 内 authenticated 必须消解 1006 瞬断");
}

/// D5：高敏 24h、429/403 为 7d；无时间戳保守计入并说明；封号闩锁不受时间窗限制
#[test]
fn d5_desktop_log_windows_filter_stale_hits_keep_ban_latch_and_no_ts_conservative() {
    let dir = tempdir().expect("tempdir");
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).expect("mkdir");
    fs::write(
        logs.join("main.log"),
        // 30 天前：封号（不受窗口限制，必须保留） + 旧 429/403/断连（超 7d 忽略） + 旧 plan_changed（超 24h 忽略）
        "2026-11-20 10:00:00 orgId=f1f2f3f4-0000-0000-0000-000000000000 account_banned\n\
         2026-11-20 10:01:00 status: 429 rate_limit_error\n\
         2026-11-20 10:02:00 navigation to https://claude.ai/ failed with status code 403\n\
         2026-11-20 10:03:00 request failed: ERR_CONNECTION_RESET\n\
         2026-12-20 00:00:00 event=plan_changed\n\
         2026-12-21 15:00:00 status: 429 rate_limit_error\n\
         2026-12-21 16:00:00 request failed: ERR_CONNECTION_CLOSED\n",
    )
    .expect("write log");
    fs::write(
        logs.join("no_ts.log"),
        "navigation to https://claude.ai/ failed with status code 403\n\
         Error: net::ERR_CONNECTION_RESET\n",
    )
    .expect("write no_ts");

    let now_ms = DateTime::parse_from_rfc3339("2026-12-22T12:00:00Z")
        .expect("ts")
        .timestamp_millis();
    let summary = scan_desktop_logs_at(
        &[DesktopDataRoot { kind: "Test".into(), dir: dir.path().to_path_buf() }],
        now_ms,
    );
    assert_eq!(summary.account_banned_hits, 1, "30 天前封号闩锁不得被时间窗过滤");
    assert_eq!(summary.plan_changed_hits, 0, "超过 24h 的 plan_changed 必须被窗口过滤");
    assert_eq!(summary.rate_limit_429_hits, 1, "仅保留 7d 内的 1 次 429");
    assert_eq!(summary.cf_shield_403_hits, 1, "30 天前 403 过滤，无时间戳行保守计入");
    assert_eq!(summary.disconnect_hits, 2, "30 天前断连被 7d 窗口过滤，保留 7d 内 1 条 + 无时间戳保守计入 1 条");
    assert!(
        summary
            .recent_samples
            .iter()
            .any(|s| s.category == "cf_403" && s.time.contains("无时间戳")),
        "无时间戳保守计入样本应明确说明"
    );
}

/// D6：settings.json 读取失败必须报错而非回报“无需修改”；还原后复扫列出 apiKeyHelper 与项目/shell/IDE 来源
#[test]
fn d6_restore_endpoint_errors_on_unreadable_settings_and_lists_manual_residuals() {
    let dir = tempdir().expect("tempdir");
    let settings = dir.path().join("settings.json");

    // 1. 非法 UTF-8 读取失败必须返回 Err，绝不回报“无需修改”
    fs::write(&settings, [0xFFu8, 0xFE, 0x80, 0x81]).expect("write invalid utf8");
    let err = restore_settings_endpoint_and_collect_residuals(Some(dir.path()), Vec::new())
        .expect_err("读取失败必须返回 Err");
    assert!(err.contains("读取 settings.json 失败"));

    // 2. 清理 env 非官方端点后，复扫仍应检出 apiKeyHelper 与外部手动来源
    fs::write(
        &settings,
        r#"{
            "env": { "ANTHROPIC_BASE_URL": "https://relay.example.com" },
            "apiKeyHelper": "/usr/local/bin/custom-key.sh"
        }"#,
    )
    .expect("write settings");
    let (action, residuals) = restore_settings_endpoint_and_collect_residuals(
        Some(dir.path()),
        vec![
            "~/.bashrc ANTHROPIC_BASE_URL=proxy.demo.test".into(),
            "Code 扩展配置 ANTHROPIC_BASE_URL=ide.demo.test".into(),
        ],
    )
    .expect("restore ok");
    assert!(action.is_some());
    assert!(residuals.iter().any(|r| r.contains("apiKeyHelper")));
    assert!(residuals.iter().any(|r| r.contains(".bashrc")));
    assert!(residuals.iter().any(|r| r.contains("Code 扩展配置")));

    let msg = format_restore_endpoint_result(&[], &residuals);
    assert!(!msg.contains("无需修改"), "存在手动残留来源时不得回报无需修改");
    assert!(msg.contains("apiKeyHelper"));
}

/// D7：第三方接管 statusLine 后重挂再关闭，优先恢复当前透传命令，不丢失第三方命令
#[test]
fn d7_statusline_disable_prefers_chained_third_party_over_initial_baseline() {
    let dir = tempdir().expect("tempdir");
    let settings_path = dir.path().join("settings.json");
    let chain_path = dir.path().join("statusline-chain.json");
    let quota_path = dir.path().join("statusline-quota.json");

    // 第三方先接管了 statusLine，再由本工具挂载桥接
    let third_party = r#"{"statusLine":{"type":"command","command":"node /opt/my-third-party-sl.js","padding":1}}"#;
    let (patched, orig_opt) =
        patch_settings_json_statusline_bridge(Some(third_party), &PathBuf::from("C:\\FD\\fd-quota-bridge.exe"))
            .expect("patch");
    fs::write(&settings_path, &patched).expect("write settings");
    let chain = StatusLineChainConfig {
        captured_at_ms: 1_798_000_000_000,
        original_command: Some("node /opt/my-third-party-sl.js".into()),
        original_statusline: orig_opt,
    };
    fs::write(&chain_path, serde_json::to_string_pretty(&chain).expect("json")).expect("write chain");

    // 情况 A：首次基线为空（与透传第三方命令不同），关闭优先恢复第三方且保留首次基线（should_clear == false）
    let (_, should_clear_diff) =
        disable_statusline_bridge_with_paths(&settings_path, &chain_path, &quota_path, None)
            .expect("disable diff");
    assert!(!should_clear_diff, "透传命令与首次基线不同时必须保留首次基线");
    let after: Value = serde_json::from_str(&fs::read_to_string(&settings_path).expect("read")).expect("json");
    assert_eq!(
        after.pointer("/statusLine/command").and_then(Value::as_str),
        Some("node /opt/my-third-party-sl.js"),
        "关闭桥接绝不得丢掉第三方 statusLine 命令"
    );
    assert_eq!(after.pointer("/statusLine/padding").and_then(Value::as_i64), Some(1));

    // 情况 B：用户原本就有该第三方 statusLine（首次基线 == 当前透传），关闭恢复后应清除首次基线防后续整体撤回覆写
    fs::write(&settings_path, &patched).expect("rewrite settings");
    fs::write(&chain_path, serde_json::to_string_pretty(&chain).expect("json")).expect("rewrite chain");
    let base_same = json!({"type": "command", "command": "node /opt/my-third-party-sl.js", "padding": 1});
    let (_, should_clear_same) =
        disable_statusline_bridge_with_paths(&settings_path, &chain_path, &quota_path, Some(&base_same))
            .expect("disable same");
    assert!(should_clear_same, "透传还原值与首次基线一致时应清除首次基线");
}

/// D8：按 message.id + requestId 去重多内容块，缺失两者时保持逐行计数
#[test]
fn d8_jsonl_dedup_by_message_id_and_request_id_keeps_unidentified_lines() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("projects").join("demo");
    fs::create_dir_all(&proj).expect("mkdir");
    let now_ms = Utc::now().timestamp_millis();
    let ts = DateTime::<Utc>::from_timestamp_millis(now_ms - 60_000)
        .expect("ts")
        .to_rfc3339();
    // 同一回复写成 3 个 content block（共享 message.id + requestId），另加 2 条无 id 行
    let content = format!(
        "{{\"timestamp\":\"{ts}\",\"requestId\":\"req_1\",\"message\":{{\"id\":\"msg_1\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":20,\"cache_read_input_tokens\":50}}}}}}\n\
         {{\"timestamp\":\"{ts}\",\"requestId\":\"req_1\",\"message\":{{\"id\":\"msg_1\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":45,\"cache_read_input_tokens\":50}}}}}}\n\
         {{\"timestamp\":\"{ts}\",\"requestId\":\"req_1\",\"message\":{{\"id\":\"msg_1\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":45,\"cache_read_input_tokens\":50}}}}}}\n\
         {{\"timestamp\":\"{ts}\",\"message\":{{\"usage\":{{\"input_tokens\":10,\"output_tokens\":5,\"cache_read_input_tokens\":0}}}}}}\n\
         {{\"timestamp\":\"{ts}\",\"message\":{{\"usage\":{{\"input_tokens\":15,\"output_tokens\":7,\"cache_read_input_tokens\":0}}}}}}\n"
    );
    fs::write(proj.join("s.jsonl"), content).expect("write jsonl");

    let behavior = scan_offline_jsonl_behavior(Some(dir.path()), now_ms);
    assert_eq!(behavior.last_24h.assistant_turns, 3, "3 行同 id 应去重为 1 轮，加上 2 行无 id 共 3 轮");
    assert_eq!(behavior.last_24h.input_tokens, 125, "100 + 10 + 15");
    assert_eq!(behavior.last_24h.output_tokens, 57, "45 + 5 + 7");
    assert_eq!(behavior.last_24h.cache_read_tokens, 50);
}

/// D9：安全提取主机与端口，绝不带出 query、密码或回显畸形原文
#[test]
fn d9_extract_safe_host_strips_query_password_and_masks_invalid_url() {
    assert_eq!(extract_safe_host("https://relay.example.com:8443/v1?api_key=sk-secret"), "relay.example.com:8443");
    assert_eq!(extract_safe_host("https://relay.example.com?token=secret123"), "relay.example.com");
    assert_eq!(extract_safe_host("https://user:superSecretPass@proxy.example.com?a=b@c"), "proxy.example.com");
    assert_eq!(extract_safe_host("not a valid url sk-secret-123"), "custom");
    assert_eq!(extract_safe_host("user:superSecretPassword"), "custom");
    assert!(!extract_safe_host("https://user:secret@bad host/path?k=v").contains("secret"));
}

/// D10：Orca 两个额度窗口独立判断过期（7d 新鲜时，过期的 5h 必须判过期而不共用较新时间戳）
#[test]
fn d10_orca_quota_expires_five_hour_and_seven_day_windows_independently() {
    let dir = tempdir().expect("tempdir");
    let now_sec = 1_798_000_000i64;
    let now_ms = now_sec * 1000;
    let stale_5h_sec = now_sec - 8 * 3600; // 8 小时前（已超过 5h 窗口）
    let fresh_7d_sec = now_sec - 60; // 1 分钟前（新鲜）

    let prof_home = dir.path().join("claude-profiles").join("acct1").join("home");
    fs::create_dir_all(&prof_home).expect("mkdir");
    fs::write(
        prof_home.join(".claude.json"),
        r#"{"oauthAccount":{"organizationUuid":"a1b2c3d4-1111-2222-3333-444455556666"}}"#,
    )
    .expect("write claude.json");
    fs::write(
        dir.path().join("orca-usage-readings.json"),
        serde_json::to_string(&json!({
            "series": {
                "local|claude|acct1|session": { "points": [[stale_5h_sec, 66.0]] },
                "local|claude|acct1|weekly": { "points": [[fresh_7d_sec, 42.0]] }
            }
        }))
        .expect("json"),
    )
    .expect("write readings");

    let orca = probe_orca_claude_usage_from_dir(dir.path(), Some("a1b2c3d4"), None)
        .expect("应成功读取 Orca 额度");
    assert_eq!(orca.five_hour_fetched_at_ms, Some(stale_5h_sec * 1000));
    assert_eq!(orca.seven_day_fetched_at_ms, Some(fresh_7d_sec * 1000));

    let local = LocalAccountAudit {
        orca_usage: Some(orca),
        ..Default::default()
    };
    let summary = build_quota_summary(&local, None, None, false, now_ms, true, false, Some("a1b2c3d4"));
    assert_eq!(summary.five_hour_pct, None, "8 小时前的 5h 窗口必须独立判过期");
    assert!(summary.five_hour_offline_note.is_some());
    assert_eq!(summary.seven_day_pct, Some(42), "1 分钟前的 7d 窗口保持有效展示");
}

/// D11：缓存含非法字节时先备份再恢复；非 NotFound 的 IO 错误禁止写回覆写
#[test]
fn d11_audit_cache_backs_up_invalid_bytes_and_refuses_overwrite_on_io_error() {
    let dir = tempdir().expect("tempdir");

    // 1. 非法 UTF-8 字节：写操作前必须先生成 .corrupt-* 备份
    let corrupt_path = dir.path().join("audit-cache.json");
    let raw_corrupt = [0xFFu8, 0xFE, 0x00, 0x7B];
    fs::write(&corrupt_path, raw_corrupt).expect("write corrupt");
    let sample_cache = ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: Some("abcd1234".into()),
        verify_count: 1,
        last_verified_at_ms: Some(1_798_000_000_000),
        last_snapshot: None,
    };
    save_profile_cloud_cache(&corrupt_path, &sample_cache).expect("备份损坏文件后可重建");
    let backup_exists = fs::read_dir(dir.path())
        .expect("readdir")
        .flatten()
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("audit-cache.json.corrupt-")
        });
    assert!(backup_exists, "非法 UTF-8 损坏缓存必须在重建前生成 .corrupt-* 备份");

    // 2. 非 NotFound 的 IO 错误（例如目标路径为目录导致读取失败）：禁止写回覆盖并返回 Err
    let io_err_path = dir.path().join("blocked-cache-dir");
    fs::create_dir_all(&io_err_path).expect("mkdir");
    let err = save_profile_cloud_cache(&io_err_path, &sample_cache)
        .expect_err("非 NotFound IO 错误必须中止写回");
    assert!(err.contains("拒绝覆盖") || err.contains("读取账户审计缓存失败"));
}

/// D12：LRU 缓存超上限时仅逐项淘汰最久未访问项，绝不整表清空；HUD 扫描跳过无关全量扫描
#[test]
fn d12_lru_cache_evicts_single_oldest_and_hud_skips_unrelated_full_scan() {
    let mut cache: BoundedLruCache<u32> = BoundedLruCache::new();
    let p1 = PathBuf::from("a.jsonl");
    let p2 = PathBuf::from("b.jsonl");
    let p3 = PathBuf::from("c.jsonl");
    let p4 = PathBuf::from("d.jsonl");

    cache.insert_bounded(p1.clone(), 1, 3);
    cache.insert_bounded(p2.clone(), 2, 3);
    cache.insert_bounded(p3.clone(), 3, 3);
    // 访问 p1 刷新其活跃度，此时最久未访问的是 p2
    assert_eq!(cache.get_touch(&p1), Some(&1));
    cache.insert_bounded(p4.clone(), 4, 3);

    assert_eq!(cache.len(), 3, "超上限必须逐项淘汰而非整表清空");
    assert!(!cache.contains_key(&p2), "最久未访问的 p2 应被淘汰");
    assert!(cache.contains_key(&p1) && cache.contains_key(&p3) && cache.contains_key(&p4));

    // HUD 轻量扫描跳过 settings/hygiene 与 jsonl 行为扫描，仅读取额度所需源
    let dir = tempdir().expect("tempdir");
    let cli_dir = dir.path().join(".claude");
    fs::create_dir_all(cli_dir.join("projects").join("p")).expect("mkdir");
    fs::write(cli_dir.join("settings.json"), r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#).expect("write");
    let now_ms = Utc::now().timestamp_millis();
    let ts = DateTime::<Utc>::from_timestamp_millis(now_ms - 60_000).expect("ts").to_rfc3339();
    fs::write(
        cli_dir.join("projects").join("p").join("t.jsonl"),
        format!("{{\"timestamp\":\"{ts}\",\"message\":{{\"usage\":{{\"input_tokens\":50,\"output_tokens\":10}}}}}}\n"),
    )
    .expect("write jsonl");
    let ctx = ProfileContext {
        profile_id: "default".into(),
        cli_config_dir: Some(cli_dir),
        claude_json_path: None,
        desktop_data_dirs: Vec::new(),
        expected_geo: None,
        bound_proxy_port: None,
        scan_system_env: false,
    };
    let hud_local = scan_local_profile_for_hud_at(&ctx, now_ms);
    assert!(!hud_local.hygiene.settings_exists, "HUD 轻量扫描不应触发无关 settings/hygiene 全量扫描");
    assert_eq!(hud_local.behavior.files_scanned_7d, 0, "HUD 轻量扫描不应触发无关 jsonl 全量扫描");
}

/// 退回 1（D4）：云端 Pro、.claude.json 仍为 Free 且修改时间更新时，主报告与 HUD 必须仍是 Pro 且额度保留
#[test]
fn d4_cli_mtime_never_downgrades_cloud_paid_in_report_or_hud() {
    let dir = tempdir().expect("tempdir");
    let cache_path = dir.path().join("audit-cache.json");
    let cj_path = dir.path().join(".claude.json");
    let now_ms = Utc::now().timestamp_millis();
    let cloud_ts = now_ms - 3_600_000;
    let pro_snap = synthetic_cloud_snap("a1b2c3d4", "Pro", cloud_ts);
    let pro_cache = ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: Some("a1b2c3d4".into()),
        verify_count: 1,
        last_verified_at_ms: Some(cloud_ts),
        last_snapshot: Some(pro_snap.clone()),
    };
    save_profile_cloud_cache(&cache_path, &pro_cache).expect("save cache");

    fs::write(
        &cj_path,
        r#"{"oauthAccount":{"organizationUuid":"a1b2c3d4-0000-0000-0000-000000000000","organizationType":"default_claude_ai"}}"#,
    )
    .expect("write claude.json");
    let ctx = ProfileContext {
        profile_id: "default".into(),
        cli_config_dir: None,
        claude_json_path: Some(cj_path),
        desktop_data_dirs: Vec::new(),
        expected_geo: None,
        bound_proxy_port: None,
        scan_system_env: false,
    };
    let mut local = scan_local_profile_for_hud_at(&ctx, now_ms);
    local.claude_json.modified_at_ms = Some(now_ms);
    assert!(resolve_local_free_downgrade_for_cloud_paid(&local, Some(&pro_snap), true).is_none());

    let report = build_account_audit_report_with_known(local, Some(&pro_cache), &healthy_runtime(), &HashMap::new());
    assert_eq!(report.plan, "Pro", "CLI 文件 mtime 不得把云端 Pro 误降级为 Free");
    assert_eq!(report.quota.five_hour_pct, Some(12), "主报告额度必须保留");

    let hud = super::super::collect_quick_hud_quota(&ctx, &cache_path);
    assert_eq!(hud.five_hour_pct, Some(12), "HUD 口径必须与主报告一致，不得因 .claude.json 旧 Free 清空额度");
}

/// 退回 2（D3）：连续两次 KYC 探针未知仍持续沿用上次已知受限状态，直至探针成功
#[test]
fn d3_consecutive_unknown_kyc_preserves_restricted_state() {
    let t0 = 1_798_000_000_000i64;
    let mut snap1 = synthetic_cloud_snap("c1c2c3c4", "Pro", t0);
    snap1.kyc_probe_ok = true;
    snap1.persona_kyc_status = Some("pending".into());
    let cache1 = ProfileCloudCache {
        profile_id: "default".into(),
        bound_workspace_geo: Some("US".into()),
        bound_org_prefix8: Some("c1c2c3c4".into()),
        verify_count: 1,
        last_verified_at_ms: Some(t0),
        last_snapshot: Some(snap1),
    };

    let mut snap2 = synthetic_cloud_snap("c1c2c3c4", "Pro", t0 + 60_000);
    snap2.kyc_probe_ok = false;
    snap2.persona_kyc_status = None;
    merge_unknown_probe_fields_from_prev(&mut snap2, Some(&cache1));
    assert_eq!(snap2.persona_kyc_status.as_deref(), Some("pending"));
    assert!(!snap2.kyc_probe_ok);

    let cache2 = ProfileCloudCache { last_snapshot: Some(snap2), verify_count: 2, ..cache1 };
    let mut snap3 = synthetic_cloud_snap("c1c2c3c4", "Pro", t0 + 120_000);
    snap3.kyc_probe_ok = false;
    snap3.persona_kyc_status = None;
    merge_unknown_probe_fields_from_prev(&mut snap3, Some(&cache2));
    assert_eq!(snap3.persona_kyc_status.as_deref(), Some("pending"), "连续第二次未知仍必须沿用旧 KYC 受限状态");
    assert!(snap3.active_flag_types.iter().any(|f| f == "kyc_pending"));
}

/// 退回 4（D7）：写 statusline-chain.json 失败时必须中止接管并返回 Err，绝不修改 settings.json
#[test]
fn d7_chain_write_failure_aborts_takeover_without_modifying_settings() {
    let dir = tempdir().expect("tempdir");
    let settings_path = dir.path().join("settings.json");
    let original = r#"{"statusLine":{"type":"command","command":"node /opt/keep-me.js"}}"#;
    fs::write(&settings_path, original).expect("write settings");
    // 将 chain_path 指向已存在目录，强制写入失败
    let bad_chain_path = dir.path().join("chain-dir-blocker");
    fs::create_dir_all(&bad_chain_path).expect("mkdir");

    let err = enable_statusline_bridge_with_capture(
        &settings_path,
        &bad_chain_path,
        &PathBuf::from("C:\\FD\\fd-quota-bridge.exe"),
        |_, _, _| Ok(()),
    )
    .expect_err("写 statusline-chain.json 失败必须中止接管");
    assert!(err.contains("statusline-chain.json"));
    assert_eq!(fs::read_to_string(&settings_path).expect("read"), original, "失败时 settings.json 必须原样未动");
}

/// 第 6 项（orgid+404）：复用 watchdog::cross_account_match，拒绝毫秒/UUID/耗时误命中并命中真实 HTTP 404
#[test]
fn d14_desktop_log_cross_org_404_uses_strict_http_semantics() {
    let dir = tempdir().expect("tempdir");
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).expect("mkdir");
    fs::write(
        logs.join("false_pos.log"),
        "2026-12-22T01:42:49.404Z [info] using token for orgId=11111111-2222-4333-8444-555555555555\n\
         2026-12-22 01:42:49 [info] orgId=a4042ea6-404b-4404-8404-123456789404 latency=404ms len=404\n",
    )
    .expect("write fp");
    let now_ms = DateTime::parse_from_rfc3339("2026-12-22T12:00:00Z").expect("ts").timestamp_millis();
    let fp = scan_desktop_logs_at(&[DesktopDataRoot { kind: "Test".into(), dir: dir.path().to_path_buf() }], now_ms);
    assert_eq!(fp.cross_org_404_hits, 0, "时间戳毫秒/UUID 片段/耗时数字 404 不得误报 cross_org_404");

    fs::write(
        logs.join("true_pos.log"),
        "2026-12-22 02:00:00 [error] GET /api/organizations orgId=7aacf131 returned 404\n\
         2026-12-22 02:01:00 [warn] sessionKey names a different account than flow orgId=7aacf131\n",
    )
    .expect("write tp");
    let tp = scan_desktop_logs_at(&[DesktopDataRoot { kind: "Test".into(), dir: dir.path().to_path_buf() }], now_ms);
    assert_eq!(tp.cross_org_404_hits, 2, "真实 HTTP 404 与 sessionKey 跨号文案必须命中");
}

/// 严格基线失败分支：4 处（端点还原、隐私降噪、statusLine 接管、sys_env 清理）基线落盘失败均中止且不改配置
#[test]
fn d_strict_baseline_failure_aborts_all_four_config_mutations() {
    let dir = tempdir().expect("tempdir");
    let settings = dir.path().join("settings.json");

    // 1. audit_guards::restore_settings_endpoint_with_capture
    let relay_cfg = r#"{"env":{"ANTHROPIC_BASE_URL":"https://relay.demo.test"}}"#;
    fs::write(&settings, relay_cfg).expect("write");
    assert!(restore_settings_endpoint_with_capture(Some(dir.path()), Vec::new(), |_, _, _| Err("disk full".into())).is_err());
    assert_eq!(fs::read_to_string(&settings).expect("read"), relay_cfg, "端点还原基线失败不得改 settings.json");

    // 2. apply_claude_privacy_env_fix_with_capture
    let plain_cfg = r#"{"env":{}}"#;
    fs::write(&settings, plain_cfg).expect("write");
    assert!(apply_claude_privacy_env_fix_with_capture(dir.path(), |_, _, _| Err("disk full".into())).is_err());
    assert_eq!(fs::read_to_string(&settings).expect("read"), plain_cfg, "隐私降噪基线失败不得改 settings.json");

    // 3. enable_statusline_bridge_with_capture
    let sl_cfg = r#"{"statusLine":{"type":"command","command":"node /opt/orig.js"}}"#;
    let chain = dir.path().join("statusline-chain.json");
    fs::write(&settings, sl_cfg).expect("write");
    assert!(enable_statusline_bridge_with_capture(
        &settings,
        &chain,
        &PathBuf::from("C:\\FD\\fd-quota-bridge.exe"),
        |_, _, _| Err("disk full".into()),
    )
    .is_err());
    assert_eq!(fs::read_to_string(&settings).expect("read"), sl_cfg, "statusLine 基线失败不得改 settings.json");
    assert!(!chain.exists(), "statusLine 基线失败也不得写 statusline-chain.json");

    // 4. sys_env 先采后删守卫
    let mut mutated = false;
    assert!(run_after_strict_baseline(true, || Err("baseline locked".into()), || {
        mutated = true;
        Ok(())
    })
    .is_err());
    assert!(!mutated, "sys_env 基线失败绝不得执行注册表删除");
}

/// D7 回归：第三方命令→开启→再次开启→关闭须保留原第三方配置；用户手动移除 statusLine 后重开不恢复旧命令
#[test]
fn d7_re_enable_when_already_ours_preserves_chain_and_manual_clear_drops_old_chain() {
    let dir = tempdir().expect("tempdir");
    let settings = dir.path().join("settings.json");
    let chain = dir.path().join("statusline-chain.json");
    let quota = dir.path().join("statusline-quota.json");
    let third_party = json!({"type": "command", "command": "node /opt/custom-sl.js", "padding": 2});
    fs::write(&settings, serde_json::to_string_pretty(&json!({"statusLine": third_party})).expect("json"))
        .expect("write");

    let msg1 = enable_statusline_bridge_with_capture(
        &settings, &chain, &PathBuf::from("C:\\FD\\v1\\fd-quota-bridge.exe"), |_, _, _| Ok(()),
    ).expect("enable 1");
    assert!(msg1.contains("链式无损透传"));
    assert!(chain.exists());

    // 再次开启（升级刷新路径）：statusLine 已是本工具桥接，必须保留 chain 与透传提示
    let msg2 = enable_statusline_bridge_with_capture(
        &settings, &chain, &PathBuf::from("C:\\FD\\v2\\fd-quota-bridge.exe"), |_, _, _| Ok(()),
    ).expect("enable 2");
    assert!(msg2.contains("链式无损透传"), "再次开启时应保留透传提示");
    assert!(chain.exists(), "已是本工具桥接时再次开启绝不得删掉 statusline-chain.json");

    // 关闭桥接：应完整恢复原第三方配置（含 padding=2）
    disable_statusline_bridge_with_paths(&settings, &chain, &quota, Some(&third_party)).expect("disable");
    let after: Value = serde_json::from_str(&fs::read_to_string(&settings).expect("read")).expect("json");
    assert_eq!(after.get("statusLine"), Some(&third_party), "关闭后须还原完整第三方 statusLine");

    // 场景 2：用户手动移除了 statusLine 后重新开启（此时若磁盘残留旧 chain 须被清理），再关闭不恢复旧命令
    fs::write(&chain, r#"{"capturedAtMs":1,"originalCommand":"node /opt/stale.js"}"#).expect("seed stale chain");
    fs::write(&settings, "{}").expect("user removed statusLine");
    let msg3 = enable_statusline_bridge_with_capture(
        &settings, &chain, &PathBuf::from("C:\\FD\\v2\\fd-quota-bridge.exe"), |_, _, _| Ok(()),
    ).expect("enable 3");
    assert!(!msg3.contains("链式无损透传"));
    assert!(!chain.exists(), "用户已移除 statusLine 后重开必须清理残留旧 chain");
    disable_statusline_bridge_with_paths(&settings, &chain, &quota, None).expect("disable 2");
    let after2: Value = serde_json::from_str(&fs::read_to_string(&settings).expect("read")).expect("json");
    assert!(after2.get("statusLine").is_none(), "无第三方配置关闭后不得恢复旧命令");
}
}
