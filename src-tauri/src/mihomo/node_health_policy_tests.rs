//! 节点断连分级、24h 时间衰减自愈、单次超时软降级与 AGY 评分策略单测。

use std::collections::HashMap;

use super::node_health_policy::{
    build_best_node_rank_key, calculate_drop_stability_score, classify_drop_health,
    classify_drop_health_with_healing, compute_recent_drop_stats_timed, count_24h_landing_drifts,
    evaluate_strict_node_grade, evaluate_strict_node_grade_v2, is_agy_split_cross_region,
    is_exit_integrity_verified, is_valid_non_blocked_country_code, is_within_time_window,
    resolve_anthropic_probe_sample_rtt, resolve_drop_severity, resolve_effective_offline_rounds,
    resolve_node_drop_stats, resolve_node_jitter, should_accept_dual_ai_disk_merge,
    BestNodeRankInput, DropHealthTier, NodeGradeInput, DROP_DECAY_WINDOW_SECS,
    DROP_WARN_MIN_PER_MILLE, MAX_FUTURE_CLOCK_SKEW_SECS, SEVERE_DROP_DENOM,
};
use super::quic_audit::{
    and_allow_rule_may_hijack_domain_quic, dst_port_clause_excludes_443,
    geosite_may_hijack_quic_domain, is_exact_domain_quic_reject_and,
};
use super::{
    apply_offline_round_to_record, compute_real_jitter_ms, effective_offline_rounds,
    migrate_legacy_outcomes_if_needed, pick_best_verified_node_from_snapshots,
    push_node_probe_sample_to_record, sort_nodes_by_region_speed_score,
    summarize_claude_trace_samples, NodeItem, NodeStabilityRecord, VerifiedNodeRecord,
};

fn base_grade_input<'a>() -> NodeGradeInput<'a> {
    NodeGradeInput {
        node_name: "[A]US PrivateNET 01",
        raw_score: 90,
        delay_ms: Some(150),
        jitter_ms: 4,
        drop_rate_pct: 0.0,
        has_fresh_verified: true,
        asn_verified_blocked: false,
        cf_blocked: false,
        claude_status: "ok",
        gemini_status: "ok",
        agy_auth_status: "verified_ok",
        agy_infer_verified: true,
        agy_infer_restricted: false,
        agy_split_cross_region: false,
        dual_ai_ok: true,
        drop_tier: DropHealthTier::Healthy,
        consecutive_offline_rounds: 0,
        risk_level: "isp",
        web_cf_challenge: false,
        multi_ip_pool: false,
        ipv6_leak_risk: false,
        ipv6_leak_detail: "",
        drift_count_24h: 0,
        exit_trace_success_count: 3,
        agy_country_known: true,
        jitter_sample_count: 3,
    }
}

#[test]
fn occasional_single_or_double_drops_do_not_isolate_and_mark_flaky_warn() {
    // 1/12 (8.3%), 1/10 (10%), 1/9 (11.1%), 2/12 (16.7%) 均不进隔离区
    assert_eq!(classify_drop_health(12, 1, 8.3, 0), DropHealthTier::FlakyWarn);
    assert_eq!(classify_drop_health(10, 1, 10.0, 0), DropHealthTier::FlakyWarn);
    assert_eq!(classify_drop_health(9, 1, 11.1, 0), DropHealthTier::FlakyWarn);
    assert_eq!(classify_drop_health(12, 2, 16.7, 0), DropHealthTier::FlakyWarn);

    let mut inp = base_grade_input();
    inp.drop_tier = DropHealthTier::FlakyWarn;
    let grade = evaluate_strict_node_grade_v2(&inp);
    assert!(!grade.node_unusable, "偶发波动不得进入隔离区");
    assert_eq!(grade.recommendation, "偶发波动");
    assert!(grade.network_flaky_warn);
    assert_eq!(grade.drop_severity, "warn");
    assert!(grade.score >= 93, "五维安全权重下，固定单 IP 住宅偶发 1 次波动仍应保持高分，实际 {}", grade.score);
}

#[test]
fn sustained_high_drops_or_consecutive_two_fails_enter_severe_isolate() {
    assert_eq!(classify_drop_health(12, 3, 25.0, 0), DropHealthTier::SevereIsolate);
    assert_eq!(classify_drop_health(6, 3, 50.0, 0), DropHealthTier::SevereIsolate);
    assert_eq!(classify_drop_health(4, 2, 50.0, 2), DropHealthTier::SevereIsolate);
    assert_eq!(classify_drop_health(2, 2, 100.0, 2), DropHealthTier::SevereIsolate);

    let mut inp = base_grade_input();
    inp.drop_tier = DropHealthTier::SevereIsolate;
    let grade = evaluate_strict_node_grade_v2(&inp);
    assert!(grade.node_unusable);
    assert!(grade.score <= 35);
    assert_eq!(grade.recommendation, "高断连不可用");
}

#[test]
fn decay_ignores_stale_failures_older_than_24h() {
    let now = 1_800_100_000i64;
    let old = now - DROP_DECAY_WINDOW_SECS - 120;
    let timed = vec![
        (old, false),
        (old + 10, false),
        (old + 20, false),
        (now - 600, true),
        (now - 300, true),
    ];
    let stats = compute_recent_drop_stats_timed(&timed, &[], 5, 3, now);
    assert_eq!(stats.sample_count, 2);
    assert_eq!(stats.fail_count, 0);
    assert_eq!(stats.drop_rate_pct, 0.0);
    assert_eq!(classify_drop_health_with_healing(stats), DropHealthTier::Healthy);

    // 若全部样本都在 24h 之前，断连率归零
    let all_old = vec![(old, false), (old + 5, false)];
    let empty_stats = compute_recent_drop_stats_timed(&all_old, &[], 2, 2, now);
    assert_eq!(empty_stats.sample_count, 0);
    assert_eq!(empty_stats.drop_rate_pct, 0.0);
    assert_eq!(classify_drop_health_with_healing(empty_stats), DropHealthTier::Healthy);
}

#[test]
fn stepped_healing_demotes_severe_isolate_to_flaky_at_3_oks_and_heals_at_6_oks() {
    // 前面 3 次失败（3/6 = 50% >= 20%），末尾连续 3 次成功 -> 平滑降级为 FlakyWarn（观察降权，不直接洗白）
    let legacy_3ok = vec![false, false, false, true, true, true];
    let s3 = compute_recent_drop_stats_timed(&[], &legacy_3ok, 6, 3, 1_800_000_000);
    assert_eq!(s3.tail_consecutive_oks, 3);
    assert_eq!(classify_drop_health_with_healing(s3), DropHealthTier::FlakyWarn);

    // 末尾连续 5 次成功但总断连仍 >= 20%（3/8 = 37.5%）-> 仍维持 FlakyWarn
    let legacy_5ok = vec![false, false, false, true, true, true, true, true];
    let s5 = compute_recent_drop_stats_timed(&[], &legacy_5ok, 8, 3, 1_800_000_000);
    assert_eq!(s5.tail_consecutive_oks, 5);
    assert_eq!(classify_drop_health_with_healing(s5), DropHealthTier::FlakyWarn);

    // 末尾连续 6 次成功（3/9 = 33.3%）-> 完全回归 Healthy
    let legacy_6ok = vec![false, false, false, true, true, true, true, true, true];
    let s6 = compute_recent_drop_stats_timed(&[], &legacy_6ok, 9, 3, 1_800_000_000);
    assert_eq!(s6.tail_consecutive_oks, 6);
    assert_eq!(classify_drop_health_with_healing(s6), DropHealthTier::Healthy);

    // 普通 FlakyWarn（如 1/12 末尾全通）维持 3 连成直接回 Healthy
    let us_01 = vec![
        true, true, false, true, true, true, true, true, true, true, true, true,
    ];
    let s1 = compute_recent_drop_stats_timed(&[], &us_01, 12, 1, 1_800_000_000);
    assert_eq!(classify_drop_health_with_healing(s1), DropHealthTier::Healthy);
}

#[test]
fn offline_grading_soft_warns_on_first_round_and_isolates_after_two_consecutive_rounds() {
    let mut first = base_grade_input();
    first.claude_status = "offline";
    first.consecutive_offline_rounds = 1;
    let g1 = evaluate_strict_node_grade_v2(&first);
    assert!(!g1.node_unusable, "首次超时应软降级不进隔离区");
    assert!(g1.score <= 52);
    assert_eq!(g1.recommendation, "超时待复测");
    assert!(g1.network_flaky_warn);

    let mut second = base_grade_input();
    second.claude_status = "offline";
    second.consecutive_offline_rounds = 2;
    let g2 = evaluate_strict_node_grade_v2(&second);
    assert!(g2.node_unusable, "连续 2 轮超时应进入隔离区");
    assert!(g2.score <= 35);
    assert_eq!(g2.recommendation, "Anthropic 连续超时");

    second.delay_ms = None;
    let g3 = evaluate_strict_node_grade_v2(&second);
    assert!(g3.node_unusable);
    assert_eq!(g3.recommendation, "持续离线不可用");
}

#[test]
fn agy_restricted_and_infer_restricted_penalize_without_claude_isolation_and_rank_after_dual_ok() {
    let mut anon_res = base_grade_input();
    anon_res.gemini_status = "restricted";
    anon_res.agy_auth_status = "";
    anon_res.dual_ai_ok = false;
    let g_anon = evaluate_strict_node_grade_v2(&anon_res);
    assert!(!g_anon.node_unusable);
    assert!(g_anon.plat_delta < 0, "AGY 匿名限区应扣平台分，实际 {}", g_anon.plat_delta);
    assert_eq!(g_anon.recommendation, "仅 Claude · AGY 限区");

    let mut infer_res = base_grade_input();
    infer_res.agy_auth_status = "infer_restricted";
    infer_res.agy_infer_restricted = true;
    infer_res.dual_ai_ok = false;
    let g_infer = evaluate_strict_node_grade_v2(&infer_res);
    assert!(!g_infer.node_unusable);
    assert!(g_infer.score < g_anon.score, "运行时实锤 400 推理限区得分应低于匿名限区");
    assert_eq!(g_infer.recommendation, "仅 Claude · AGY 推理限区");

    // pick_best_verified_node 排序：双通节点优先于推理受限节点（即便受限节点是 ISP）
    let key_dual_hosting = build_best_node_rank_key(&BestNodeRankInput {
        drift_count_24h: 0,
        web_cf_challenge: false,
        drop_flaky_warn: false,
        drop_rate_pct: 0.0,
        jitter_ms: 4,
        risk_level: "hosting",
        gemini_status: "ok",
        agy_auth_status: "verified_ok",
        agy_infer_restricted: false,
        agy_split_cross_region: false,
        node_name: "US-Host-01",
        claude_delay_ms: Some(160),
    });
    let key_infer_isp = build_best_node_rank_key(&BestNodeRankInput {
        drift_count_24h: 0,
        web_cf_challenge: false,
        drop_flaky_warn: false,
        drop_rate_pct: 0.0,
        jitter_ms: 4,
        risk_level: "isp",
        gemini_status: "ok",
        agy_auth_status: "infer_restricted",
        agy_infer_restricted: true,
        agy_split_cross_region: false,
        node_name: "US-ISP-38190",
        claude_delay_ms: Some(120),
    });
    assert!(
        key_dual_hosting < key_infer_isp,
        "双通节点应排在 AGY 推理限区节点之前"
    );
}

#[test]
fn legacy_node_stability_v2_json_without_timed_outcomes_deserializes_cleanly() {
    let legacy_json = r#"{
        "[A]US PrivateNET 01": {
            "rttSamples": [140, 145, 142],
            "probeTotal": 12,
            "probeFailures": 1,
            "recentOutcomes": [true, false, true, true, true, true, true, true, true, true, true, true],
            "landingHistory": [[1800000000, "US:38.190.xx.xx"]]
        }
    }"#;
    let map: HashMap<String, NodeStabilityRecord> =
        serde_json::from_str(legacy_json).expect("旧版 node-stability-v2.json 必须兼容反序列化");
    let rec = map.get("[A]US PrivateNET 01").unwrap();
    assert!(rec.recent_timed_outcomes.is_empty());
    assert_eq!(rec.consecutive_offline_rounds, 0);
    assert_eq!(rec.last_offline_round_unix, 0);
    assert_eq!(rec.recent_outcomes.len(), 12);
}

#[test]
fn legacy_outcomes_upgrade_backfills_timed_window_without_evaporating_history() {
    let now = 1_800_200_000i64;
    // 1) 11 败 1 胜旧缓存新增 1 次成功：绝不被洗白为 0.0%
    let mut bad_rec = NodeStabilityRecord {
        probe_total: 12,
        probe_failures: 11,
        recent_outcomes: vec![
            false, false, false, false, false, false, false, false, false, false, false, true,
        ],
        ..Default::default()
    };
    push_node_probe_sample_to_record(&mut bad_rec, Some(150), now);
    assert_eq!(bad_rec.recent_timed_outcomes.len(), 12);
    let bad_stats = compute_recent_drop_stats_timed(
        &bad_rec.recent_timed_outcomes,
        &bad_rec.recent_outcomes,
        bad_rec.probe_total,
        bad_rec.probe_failures,
        now,
    );
    assert_eq!(bad_stats.sample_count, 12);
    assert_eq!(bad_stats.fail_count, 10);
    assert!(bad_stats.drop_rate_pct > 80.0, "11 败 1 胜新增 1 胜绝不可洗白为 0.0%，实测={}", bad_stats.drop_rate_pct);

    // 2) 11 胜旧缓存新增 1 次失败：断连率应为 1/12 = 8.3%，绝不飙为 100.0%
    let mut good_rec = NodeStabilityRecord {
        probe_total: 11,
        probe_failures: 0,
        recent_outcomes: vec![true; 11],
        ..Default::default()
    };
    push_node_probe_sample_to_record(&mut good_rec, None, now);
    assert_eq!(good_rec.recent_timed_outcomes.len(), 12);
    let good_stats = compute_recent_drop_stats_timed(
        &good_rec.recent_timed_outcomes,
        &good_rec.recent_outcomes,
        good_rec.probe_total,
        good_rec.probe_failures,
        now,
    );
    assert_eq!(good_stats.sample_count, 12);
    assert_eq!(good_stats.fail_count, 1);
    assert_eq!(good_stats.drop_rate_pct, 8.3);
}

#[test]
fn consecutive_offline_rounds_respect_30min_expiry_and_reset_on_recovery() {
    let mut rec = NodeStabilityRecord::default();
    let t0 = 1_800_300_000i64;
    assert_eq!(apply_offline_round_to_record(&mut rec, true, t0), 1);
    assert_eq!(rec.last_offline_round_unix, t0);
    // 30 分钟内再次离线 -> 累加到 2
    assert_eq!(apply_offline_round_to_record(&mut rec, true, t0 + 600), 2);
    assert_eq!(effective_offline_rounds(&rec, t0 + 1200), 2);
    // 超过 30 分钟读取时视历史计数已过期归 0
    assert_eq!(effective_offline_rounds(&rec, t0 + 600 + 1801), 0);
    // 跨天/超 30 分钟再次离线 -> 重置为 1 而非累加到 3
    assert_eq!(apply_offline_round_to_record(&mut rec, true, t0 + 600 + 1801), 1);
    // 恢复畅通 -> 双双归零
    assert_eq!(apply_offline_round_to_record(&mut rec, false, t0 + 3000), 0);
    assert_eq!(rec.last_offline_round_unix, 0);
}

#[test]
fn clock_rollback_future_ts_and_i64_min_are_safely_rejected_across_windows() {
    let now = 1_800_400_000i64;
    // 1) 统一时间窗纯函数：零/负/i64::MIN/超容差未来时间戳均拒绝，+300s 容差内放行
    assert!(!is_within_time_window(0, now, DROP_DECAY_WINDOW_SECS));
    assert!(!is_within_time_window(-100, now, DROP_DECAY_WINDOW_SECS));
    assert!(!is_within_time_window(i64::MIN, now, DROP_DECAY_WINDOW_SECS));
    assert!(is_within_time_window(now + MAX_FUTURE_CLOCK_SKEW_SECS, now, DROP_DECAY_WINDOW_SECS));
    assert!(!is_within_time_window(now + MAX_FUTURE_CLOCK_SKEW_SECS + 1, now, DROP_DECAY_WINDOW_SECS));
    assert!(!is_within_time_window(now - DROP_DECAY_WINDOW_SECS - 1, now, DROP_DECAY_WINDOW_SECS));

    // 2) count_24h_landing_drifts 遇 i64::MIN 与未来时间戳不溢出且忽略非法点
    let history = vec![
        (i64::MIN, "US:1.1.xx.xx".to_string()),
        (0, "US:2.2.xx.xx".to_string()),
        (now + 3600, "JP:3.3.xx.xx".to_string()),
        (now - 600, "US:4.4.xx.xx".to_string()),
        (now - 300, "US:5.5.xx.xx".to_string()),
    ];
    assert_eq!(count_24h_landing_drifts(&history, now), 1);

    // 3) compute_recent_drop_stats_timed 过滤未来与 i64::MIN 失败样本
    let timed = vec![
        (i64::MIN, false),
        (0, false),
        (now + 3600, false),
        (now - 120, true),
    ];
    let stats = compute_recent_drop_stats_timed(&timed, &[], 4, 3, now);
    assert_eq!(stats.sample_count, 1);
    assert_eq!(stats.fail_count, 0);

    // 4) effective_offline_rounds 与 apply_offline_round_to_record 防时钟回拨/无时间戳永不过期
    let stale_zero = NodeStabilityRecord {
        consecutive_offline_rounds: 2,
        last_offline_round_unix: 0,
        ..Default::default()
    };
    assert_eq!(effective_offline_rounds(&stale_zero, now), 0);

    let mut future_rec = NodeStabilityRecord {
        consecutive_offline_rounds: 2,
        last_offline_round_unix: now + 3600,
        ..Default::default()
    };
    assert_eq!(effective_offline_rounds(&future_rec, now), 0);
    assert_eq!(apply_offline_round_to_record(&mut future_rec, true, now), 1);
}

#[test]
fn exact_integer_drop_thresholds_and_post_healing_single_fail_anti_flap() {
    // 精确整数边界：3/15 = 20.0% 进 SevereIsolate；3/16 = 18.75% 仅 FlakyWarn；1/200 = 0.5% 为 Healthy；1/199 > 0.5% 标黄 FlakyWarn
    assert_eq!(classify_drop_health(15, 3, 20.0, 0), DropHealthTier::SevereIsolate);
    assert_eq!(classify_drop_health(16, 3, 18.8, 0), DropHealthTier::FlakyWarn);
    assert_eq!(classify_drop_health(200, 1, 0.5, 0), DropHealthTier::Healthy);
    assert_eq!(classify_drop_health(199, 1, 0.5, 0), DropHealthTier::FlakyWarn);
    assert_eq!(classify_drop_health(13, 1, 7.7, 0), DropHealthTier::FlakyWarn);

    // 阶梯自愈防震荡：[3 败 + 6 胜] 已回 Healthy -> 单次偶发失败先降 FlakyWarn 观察
    let after_one_fail = vec![false, false, false, true, true, true, true, true, true, false];
    let s1 = compute_recent_drop_stats_timed(&[], &after_one_fail, 10, 4, 1_800_000_000);
    assert_eq!(s1.oks_before_last_single_fail, 6);
    assert_eq!(classify_drop_health_with_healing(s1), DropHealthTier::FlakyWarn);

    // 连续第 2 次失败 -> 正常进入 SevereIsolate
    let after_two_fails = vec![false, false, false, true, true, true, true, true, true, false, false];
    let s2 = compute_recent_drop_stats_timed(&[], &after_two_fails, 11, 5, 1_800_000_000);
    assert_eq!(classify_drop_health_with_healing(s2), DropHealthTier::SevereIsolate);

    // 单次失败后紧跟 1 次成功不反向恶化为隔离；但随后再失败（失败前仅 1 次成功 < 6）直接进 SevereIsolate
    let recovering = vec![false, false, false, true, true, true, true, true, true, false, true];
    let sr = compute_recent_drop_stats_timed(&[], &recovering, 11, 4, 1_800_000_000);
    assert_eq!(classify_drop_health_with_healing(sr), DropHealthTier::FlakyWarn);

    let fail_again = vec![false, false, false, true, true, true, true, true, true, false, true, false];
    let sf = compute_recent_drop_stats_timed(&[], &fail_again, 12, 5, 1_800_000_000);
    assert_eq!(classify_drop_health_with_healing(sf), DropHealthTier::SevereIsolate);
}

#[test]
fn pick_best_verified_node_skips_severe_isolate_and_demotes_flaky_warn() {
    let now = 1_800_500_000i64;
    let make_verified = |delay_ms: u32, risk: &str| VerifiedNodeRecord {
        country_code: "US".into(),
        masked_ip: "38.190.xx.xx".into(),
        asn_org: "TestISP".into(),
        asn_purity: "ISP 住宅".into(),
        risk_level: risk.into(),
        risk_detail: "0 滥用记录".into(),
        blocked_country: false,
        claude_status: "ok".into(),
        claude_label: "Claude ✓".into(),
        claude_probe_detail: String::new(),
        gemini_status: "ok".into(),
        gemini_label: "AGY 连通".into(),
        agy_country_code: String::new(),
        gpt_status: "ok".into(),
        gpt_label: "GPT ✓".into(),
        gpt_probe_detail: String::new(),
        cf_blocked: false,
        web_cf_challenge: false,
        claude_delay_ms: Some(delay_ms),
        multi_ip_pool: false,
        multi_ip_sample_count: 1,
        exit_trace_success_count: 3,
        ipv6_leak_risk: false,
        ipv6_leak_detail: String::new(),
        verified_at_unix: now,
        ai_probed_at_unix: now,
        probe_schema_version: 3,
        consecutive_offline_rounds: 0,
    };
    let mut verified_map = HashMap::new();
    verified_map.insert("US-Severe-Fast".to_string(), make_verified(60, "isp"));
    verified_map.insert("US-Flaky-Fast".to_string(), make_verified(80, "isp"));
    verified_map.insert("US-Healthy-Slow".to_string(), make_verified(190, "hosting"));

    let mut stab_map = HashMap::new();
    stab_map.insert(
        "US-Severe-Fast".to_string(),
        NodeStabilityRecord {
            recent_timed_outcomes: vec![(now - 120, false), (now - 60, false)],
            ..Default::default()
        },
    );
    stab_map.insert(
        "US-Flaky-Fast".to_string(),
        NodeStabilityRecord {
            recent_timed_outcomes: vec![
                (now - 300, true),
                (now - 240, true),
                (now - 180, true),
                (now - 120, true),
                (now - 60, false),
            ],
            ..Default::default()
        },
    );
    stab_map.insert(
        "US-Healthy-Slow".to_string(),
        NodeStabilityRecord {
            recent_timed_outcomes: vec![(now - 120, true), (now - 60, true)],
            ..Default::default()
        },
    );

    let candidates = vec![
        "US-Severe-Fast".to_string(),
        "US-Flaky-Fast".to_string(),
        "US-Healthy-Slow".to_string(),
    ];
    let picked = pick_best_verified_node_from_snapshots(
        &candidates,
        Some(&stab_map),
        None,
        now,
        |n| verified_map.get(n).cloned(),
        |_| "verified_ok".to_string(),
        |_, _| false,
    );
    assert_eq!(picked.as_deref(), Some("US-Healthy-Slow"), "必须跳过 SevereIsolate 并优先选健康节点而非延迟更低的 FlakyWarn");

    // 仅剩 SevereIsolate 候选时不得自动选中
    let only_severe = vec!["US-Severe-Fast".to_string()];
    let none_picked = pick_best_verified_node_from_snapshots(
        &only_severe,
        Some(&stab_map),
        None,
        now,
        |n| verified_map.get(n).cloned(),
        |_| "verified_ok".to_string(),
        |_, _| false,
    );
    assert_eq!(none_picked, None);
}

#[test]
fn flaky_drop_does_not_mask_agy_restricted_recommendations_and_legacy_helpers_behave() {
    let mut inp = base_grade_input();
    inp.drop_tier = DropHealthTier::FlakyWarn;
    inp.agy_auth_status = "infer_restricted";
    inp.agy_infer_restricted = true;
    inp.dual_ai_ok = false;
    let g_infer = evaluate_strict_node_grade_v2(&inp);
    assert_eq!(g_infer.recommendation, "偶发波动 · AGY 推理限区");

    let mut inp2 = base_grade_input();
    inp2.drop_tier = DropHealthTier::FlakyWarn;
    inp2.gemini_status = "restricted";
    inp2.agy_auth_status = "";
    inp2.dual_ai_ok = false;
    let g_anon = evaluate_strict_node_grade_v2(&inp2);
    assert_eq!(g_anon.recommendation, "偶发波动 · AGY 限区");

    // migrate_legacy_outcomes_if_needed 裁剪超长 recent_outcomes 且以旧 mtime 封顶防续命 24h
    let now = 1_800_600_000i64;
    let three_days_ago = now - 3 * DROP_DECAY_WINDOW_SECS;
    let mut rec = NodeStabilityRecord {
        recent_outcomes: vec![false; 20],
        ..Default::default()
    };
    assert!(migrate_legacy_outcomes_if_needed(&mut rec, now, Some(three_days_ago)));
    assert_eq!(rec.recent_outcomes.len(), 12);
    assert_eq!(rec.recent_timed_outcomes.len(), 12);
    let decayed = compute_recent_drop_stats_timed(
        &rec.recent_timed_outcomes,
        &rec.recent_outcomes,
        20,
        20,
        now,
    );
    assert_eq!(decayed.sample_count, 0, "3 天前 mtime 回填的老失败不得被续命 24h");

    // resolve_anthropic_probe_sample_rtt：Anthropic 离线时不因 pure_rtt 掩盖超时
    assert_eq!(resolve_anthropic_probe_sample_rtt("offline", None, Some(120)), None);
    assert_eq!(resolve_anthropic_probe_sample_rtt("unknown", None, Some(120)), None);
    assert_eq!(resolve_anthropic_probe_sample_rtt("ok", Some(200), Some(120)), Some(120));

    // resolve_node_drop_stats：空 stab_rec（无任何断连样本）回退 Mihomo 原生 history
    let empty_stab = NodeStabilityRecord {
        landing_history: vec![(now - 60, "US:1.2.xx.xx".into())],
        ..Default::default()
    };
    let fb = resolve_node_drop_stats(Some(&empty_stab), &[120, 0, 0], now);
    assert_eq!(fb.sample_count, 3);
    assert_eq!(fb.fail_count, 2);
}

#[test]
fn and_allow_quic_audit_hardens_not_or_keyword_wildcard_regex_and_geosite_attr() {
    let dom = "cloudcode-pa.googleapis.com";
    let dom_c = "cloudcodepa.googleapis.com";

    // 1) NOT,(NETWORK,TCP) 与 OR,(NETWORK,TCP),(NETWORK,UDP) 绝不可因包含 `(network,tcp)` 子串而被豁免（消除假绿）
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "((not,((network,tcp))),(domain-suffix,googleapis.com))",
            dom,
            dom_c
        ),
        "NOT,(NETWORK,TCP) 实际放行 UDP，必须拦截"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "((or,((network,tcp),(network,udp))),(domain-suffix,googleapis.com))",
            dom,
            dom_c
        ),
        "OR,(NETWORK,TCP),(NETWORK,UDP) 包含 UDP，必须拦截"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "((or,((network,tcp),(network,udp))),(dst-port,443))",
            dom,
            dom_c
        ),
        "无域名/进程排除的复合 OR 嵌套必须保守 fail-closed"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            "((not,((network,tcp))),(domain-suffix,example.org))",
            dom,
            dom_c
        ),
        "顶层明确限定无关域名时不应误报"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            "((not,((network,tcp))),(process-name,notepad.exe))",
            dom,
            dom_c
        ),
        "顶层明确限定非 AGY 进程时不应误报"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            "((network,tcp),(domain-suffix,googleapis.com))",
            dom,
            dom_c
        ),
        "顶层精确 (NETWORK,TCP) 放行规则不截胡 UDP 443"
    );

    // 2) DOMAIN-KEYWORD / DOMAIN-WILDCARD / DOMAIN-REGEX 走真实匹配
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "((network,udp),(domain-keyword,googleapis))",
            dom,
            dom_c
        ),
        "DOMAIN-KEYWORD,googleapis 必须识别为命中"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            "((network,udp),(domain-keyword,example))",
            dom,
            dom_c
        ),
        "不匹配的 DOMAIN-KEYWORD 不应误报"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "((network,udp),(domain-wildcard,*.googleapis.com))",
            dom,
            dom_c
        ),
        "DOMAIN-WILDCARD,*.googleapis.com 必须识别为命中"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            "((network,udp),(domain-wildcard,*.example.org))",
            dom,
            dom_c
        ),
        "不匹配的 DOMAIN-WILDCARD 不应误报"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            r"((network,udp),(domain-regex,googleapis\.com$))",
            dom,
            dom_c
        ),
        "匹配的 DOMAIN-REGEX 必须识别为命中"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            r"((network,udp),(domain-regex,^example\.org$))",
            dom,
            dom_c
        ),
        "不匹配的 DOMAIN-REGEX 不应误报"
    );

    // 3) GEOSITE 剥离 @attr 后缀与精确 QUIC REJECT 末尾点号容错
    assert!(geosite_may_hijack_quic_domain("gfw@!cn"));
    assert!(geosite_may_hijack_quic_domain("proxy@cn"));
    assert!(!geosite_may_hijack_quic_domain("baidu@!cn"));
    assert!(is_exact_domain_quic_reject_and(
        "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com.))",
        dom
    ));
}

#[test]
fn monotonic_dual_ai_merge_guard_and_offline_rounds_do_not_revive() {
    let now = 1_800_700_000i64;
    let disk_ok = VerifiedNodeRecord {
        country_code: "US".into(),
        masked_ip: "38.190.xx.xx".into(),
        asn_org: "TestISP".into(),
        asn_purity: "ISP 住宅".into(),
        risk_level: "isp".into(),
        risk_detail: String::new(),
        blocked_country: false,
        claude_status: "ok".into(),
        claude_label: "Claude ✓".into(),
        claude_probe_detail: String::new(),
        gemini_status: "ok".into(),
        gemini_label: "AGY 连通".into(),
        agy_country_code: String::new(),
        gpt_status: "ok".into(),
        gpt_label: "GPT ✓".into(),
        gpt_probe_detail: String::new(),
        cf_blocked: false,
        web_cf_challenge: false,
        claude_delay_ms: Some(120),
        multi_ip_pool: false,
        multi_ip_sample_count: 1,
        exit_trace_success_count: 3,
        ipv6_leak_risk: false,
        ipv6_leak_detail: String::new(),
        verified_at_unix: now,
        ai_probed_at_unix: now,
        probe_schema_version: 3,
        consecutive_offline_rounds: 2,
    };

    // 1) stability_cache 存在且已清零时，绝不被旧磁盘 consecutive_offline_rounds=2 复活
    let cleared_stab = NodeStabilityRecord {
        consecutive_offline_rounds: 0,
        last_offline_round_unix: 0,
        ..Default::default()
    };
    assert_eq!(
        resolve_effective_offline_rounds(Some(&cleared_stab), Some(&disk_ok), now + 60, 1800),
        0
    );
    // 仅当 stab_rec 缺失时才回退磁盘有效离线轮次
    assert_eq!(
        resolve_effective_offline_rounds(None, Some(&disk_ok), now + 60, 1800),
        2
    );

    // 2) 单调护栏：磁盘已有更新时间戳或 offline 与最新 stab=0 && disk=ok 矛盾时拒绝覆写
    assert!(!should_accept_dual_ai_disk_merge(
        Some(&disk_ok),
        now - 5,
        "ok",
        Some(0)
    ));
    assert!(!should_accept_dual_ai_disk_merge(
        Some(&disk_ok),
        now,
        "offline",
        Some(0)
    ));
    assert!(should_accept_dual_ai_disk_merge(
        Some(&disk_ok),
        now + 10,
        "offline",
        Some(1)
    ));
    assert!(should_accept_dual_ai_disk_merge(
        Some(&disk_ok),
        now + 10,
        "ok",
        Some(0)
    ));
}

#[test]
fn five_dim_safety_weights_prevent_dynamic_pool_from_outranking_fixed_isp_and_align_drop_severity() {
    // 1. 固定单 IP + ISP 住宅 + AGY 推理验真通 + 147ms + 1/12 (8.3%) 偶发标黄
    let mut us_isp_flaky = base_grade_input();
    us_isp_flaky.delay_ms = Some(147);
    us_isp_flaky.jitter_ms = 3;
    us_isp_flaky.drop_rate_pct = 8.3;
    us_isp_flaky.drop_tier = DropHealthTier::FlakyWarn;
    let g_us_isp = evaluate_strict_node_grade_v2(&us_isp_flaky);
    assert!(!g_us_isp.node_unusable);
    assert_eq!(g_us_isp.drop_severity, "warn");
    assert!((95..=98).contains(&g_us_isp.score), "固定住宅偶发标黄应维持 ~97 分，实际 {}", g_us_isp.score);

    // 2. 固定单 IP + 常规机房 + 0% 断连 + 低抖动 ±4ms + AGY 普通连通：封顶 86 分并标「常规固定」
    let mut us_host_clean = base_grade_input();
    us_host_clean.node_name = "[A]US Host Clean";
    us_host_clean.risk_level = "hosting";
    us_host_clean.delay_ms = Some(150);
    us_host_clean.jitter_ms = 4;
    us_host_clean.agy_auth_status = "";
    us_host_clean.agy_infer_verified = false;
    let g_us_host_clean = evaluate_strict_node_grade_v2(&us_host_clean);
    assert_eq!(g_us_host_clean.score, 86, "固定纯净机房应封顶 86 分，实际 {}", g_us_host_clean.score);
    assert_eq!(g_us_host_clean.recommendation, "常规固定");

    // 2b. 固定单 IP + 常规机房 + 高抖动 ±334ms + 0% 断连 + AGY 仅匿名连通：受高抖动封顶 78 分并标「抖动偏高」
    let mut us_host = us_host_clean;
    us_host.node_name = "[A]AI JUST FOR AGENT";
    us_host.delay_ms = Some(172);
    us_host.jitter_ms = 334;
    let g_us_host = evaluate_strict_node_grade_v2(&us_host);
    assert_eq!(g_us_host.drop_severity, "ok");
    assert_eq!(g_us_host.score, 78, "高抖动 ±334ms 机房应受高抖动封顶 78 分，实际 {}", g_us_host.score);
    assert_eq!(g_us_host.recommendation, "抖动偏高");

    // 3. 跨区动态解锁池（TW 常规 + Claude 分流 US）+ ISP 住宅 + 80ms/±2ms + 0% + AGY 仅连通：封顶 78 分
    let mut tw_pool = base_grade_input();
    tw_pool.node_name = "[A]TW PrivateNET 02";
    tw_pool.delay_ms = Some(80);
    tw_pool.jitter_ms = 2;
    tw_pool.agy_auth_status = "";
    tw_pool.agy_infer_verified = false;
    tw_pool.multi_ip_pool = true;
    tw_pool.ipv6_leak_risk = true;
    tw_pool.ipv6_leak_detail = "常规出口 TW 与 Claude 实际出口(US) 不一致";
    let g_tw_pool = evaluate_strict_node_grade_v2(&tw_pool);
    assert_eq!(g_tw_pool.score, 78, "跨区动态解锁池应封顶 78 分，实际 {}", g_tw_pool.score);

    // 4. 同节点再叠加 AGY 服务端跨区分流再扣分（受封顶或子分扣减严格不高于原值）
    tw_pool.agy_split_cross_region = true;
    let g_tw_pool_agy_split = evaluate_strict_node_grade_v2(&tw_pool);
    assert!(g_tw_pool_agy_split.score <= g_tw_pool.score);

    // 核心防倒挂断言：固定单 IP 住宅（即使 147ms+8.3% 标黄）> 固定纯净机房(86) > 跨区动态池/高抖动机房(78)
    assert!(g_us_isp.score > g_us_host_clean.score);
    assert!(g_us_host_clean.score > g_us_host.score);
    assert!(g_us_host_clean.score > g_tw_pool.score);

    // 5. 严重断连标红并进隔离区
    let mut severe = base_grade_input();
    severe.drop_rate_pct = 33.3;
    severe.drop_tier = DropHealthTier::SevereIsolate;
    let g_severe = evaluate_strict_node_grade_v2(&severe);
    assert!(g_severe.node_unusable);
    assert_eq!(g_severe.drop_severity, "bad");
    assert!(g_severe.score <= 35);

    // 6. P1-C 负例回归：未深度核验节点命中 AGY 跨区分流，分数必须低于未核验无跨区节点
    let mut unv_plain = base_grade_input();
    unv_plain.has_fresh_verified = false;
    unv_plain.risk_level = "unknown";
    unv_plain.agy_auth_status = "";
    unv_plain.agy_infer_verified = false;
    unv_plain.agy_split_cross_region = false;
    let g_unv_plain = evaluate_strict_node_grade_v2(&unv_plain);
    let mut unv_agy_split = unv_plain;
    unv_agy_split.agy_split_cross_region = true;
    let g_unv_agy_split = evaluate_strict_node_grade_v2(&unv_agy_split);
    assert!(
        g_unv_agy_split.score < g_unv_plain.score,
        "未核验节点命中 AGY 跨区分流得分 ({}) 必须低于未核验无分流 ({})",
        g_unv_agy_split.score,
        g_unv_plain.score
    );

    // 7. P1-D 负例回归：pick_best 排序中，单次偶发波动的双通住宅优先于 AGY 推理限区节点
    let key_flaky_dual = build_best_node_rank_key(&BestNodeRankInput {
        drift_count_24h: 0,
        web_cf_challenge: false,
        drop_flaky_warn: true,
        drop_rate_pct: 8.3,
        jitter_ms: 4,
        risk_level: "isp",
        gemini_status: "ok",
        agy_auth_status: "verified_ok",
        agy_infer_restricted: false,
        agy_split_cross_region: false,
        node_name: "US-ISP-Flaky",
        claude_delay_ms: Some(150),
    });
    let key_infer_res = build_best_node_rank_key(&BestNodeRankInput {
        drift_count_24h: 0,
        web_cf_challenge: false,
        drop_flaky_warn: false,
        drop_rate_pct: 0.0,
        jitter_ms: 4,
        risk_level: "isp",
        gemini_status: "ok",
        agy_auth_status: "infer_restricted",
        agy_infer_restricted: true,
        agy_split_cross_region: false,
        node_name: "US-ISP-Infer400",
        claude_delay_ms: Some(90),
    });
    assert!(key_flaky_dual < key_infer_res, "偶发波动双通住宅应优先于 AGY 推理 400 限区节点");
}

#[test]
fn drop_integer_thresholds_strictly_match_protocol_constants() {
    let severe_pct = 100.0 / (SEVERE_DROP_DENOM as f64);
    assert!(
        (severe_pct - crate::protocol::DROP_SEVERE_PCT).abs() < 1e-12,
        "SEVERE_DROP_DENOM ({}) 对应比例 {}% 必须与 DROP_SEVERE_PCT ({}%) 严格等价",
        SEVERE_DROP_DENOM,
        severe_pct,
        crate::protocol::DROP_SEVERE_PCT
    );
    let warn_min_pct = (DROP_WARN_MIN_PER_MILLE as f64) / 10.0;
    assert!(
        (warn_min_pct - crate::protocol::DROP_WARN_MIN_PCT).abs() < 1e-12,
        "DROP_WARN_MIN_PER_MILLE ({}) 对应比例 {}% 必须与 DROP_WARN_MIN_PCT ({}%) 严格等价",
        DROP_WARN_MIN_PER_MILLE,
        warn_min_pct,
        crate::protocol::DROP_WARN_MIN_PCT
    );
}

#[test]
fn agy_split_cross_region_fixed_isp_recommends_explicit_label_and_non_isolated_floor_is_36() {
    let mut split_isp = base_grade_input();
    split_isp.agy_split_cross_region = true;
    let g_split = evaluate_strict_node_grade_v2(&split_isp);
    assert!(!g_split.node_unusable);
    assert_eq!(g_split.recommendation, "AGY 跨区分流");
    let g_clean = evaluate_strict_node_grade_v2(&base_grade_input());
    assert!(g_split.score < g_clean.score);

    // 极端低分非隔离节点下限为 36（高于隔离封顶 35）
    let mut low_non_isolated = base_grade_input();
    low_non_isolated.delay_ms = Some(900);
    low_non_isolated.jitter_ms = 300;
    low_non_isolated.risk_level = "unknown";
    low_non_isolated.has_fresh_verified = false;
    low_non_isolated.multi_ip_pool = true;
    low_non_isolated.ipv6_leak_risk = true;
    low_non_isolated.ipv6_leak_detail = "常规出口与 Claude 出口不同区";
    low_non_isolated.agy_split_cross_region = true;
    low_non_isolated.web_cf_challenge = true;
    low_non_isolated.agy_infer_restricted = true;
    low_non_isolated.agy_auth_status = "infer_restricted";
    low_non_isolated.drop_tier = DropHealthTier::FlakyWarn;
    low_non_isolated.drop_rate_pct = 25.0;
    let g_low = evaluate_strict_node_grade_v2(&low_non_isolated);
    assert!(!g_low.node_unusable);
    assert!(
        (crate::protocol::NODE_SCORE_NON_ISOLATED_MIN..=45).contains(&g_low.score),
        "极端低分非隔离节点应允许下探至 36~45 区分段，实际 {}",
        g_low.score
    );
}

#[test]
fn quic_audit_preserves_regex_metachar_case_and_handles_dst_port_exclusion() {
    let dom = "cloudcode-pa.googleapis.com";
    let dom_c = "cloudcodepa.googleapis.com";

    // 1) DOMAIN-REGEX 保留原始大小写：\S 绝不因小写化反转为 \s 导致漏判
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            r"AND,((DOMAIN-REGEX,^\S+\.googleapis\.com$),(NETWORK,UDP))",
            dom,
            dom_c
        ),
        r"DOMAIN-REGEX 含 \S 元字符必须保留大小写并命中不漏判"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            r"((DOMAIN-REGEX,^\S+\.GOOGLEAPIS\.COM$),(NETWORK,UDP))",
            dom,
            dom_c
        ),
        "DOMAIN-REGEX 大小写不敏感匹配仍需命中"
    );

    // 2) 非 443 的 DST-PORT 规则消除误报，含 443 区间仍正常拦截
    assert!(dst_port_clause_excludes_443("53"));
    assert!(dst_port_clause_excludes_443("80"));
    assert!(dst_port_clause_excludes_443("80/8080"));
    assert!(dst_port_clause_excludes_443("53,80,1000-2000"));
    assert!(!dst_port_clause_excludes_443("443"));
    assert!(!dst_port_clause_excludes_443("400-500"));
    assert!(!dst_port_clause_excludes_443("80/400-500"));
    assert!(!dst_port_clause_excludes_443("500-400"));
    assert!(!dst_port_clause_excludes_443("80/invalid"));
    assert!(!dst_port_clause_excludes_443(""));

    assert!(
        !and_allow_rule_may_hijack_domain_quic("AND,((NETWORK,UDP),(DST-PORT,53))", dom, dom_c),
        "UDP 53 (DNS) 不得误报拦截 QUIC"
    );
    assert!(
        !and_allow_rule_may_hijack_domain_quic(
            "AND,((NETWORK,UDP),(DST-PORT,80),(DOMAIN-SUFFIX,googleapis.com))",
            dom,
            dom_c
        ),
        "UDP 80 不得误报拦截 QUIC"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "AND,((NETWORK,UDP),(DST-PORT,400-500))",
            dom,
            dom_c
        ),
        "UDP 400-500 含 443 必须正常拦截"
    );
    assert!(
        and_allow_rule_may_hijack_domain_quic(
            "AND,((NETWORK,UDP),(DST-PORT,400-500),(DOMAIN-SUFFIX,googleapis.com))",
            dom,
            dom_c
        ),
        "含目标域且端口区间覆盖 443 必须正常拦截"
    );
}

#[test]
fn healed_drop_monotonic_penalty_and_high_historical_drop_cap() {
    // 1. 纯函数单调性与边界校验（含非法 NaN/负值防护）
    let s0 = calculate_drop_stability_score(0.0, DropHealthTier::Healthy);
    let s8_healed = calculate_drop_stability_score(8.3, DropHealthTier::Healthy);
    let s8_flaky = calculate_drop_stability_score(8.3, DropHealthTier::FlakyWarn);
    let s33_healed = calculate_drop_stability_score(33.3, DropHealthTier::Healthy);
    let s33_flaky = calculate_drop_stability_score(33.3, DropHealthTier::FlakyWarn);
    let s_sev = calculate_drop_stability_score(33.3, DropHealthTier::SevereIsolate);
    assert!((s0 - 100.0).abs() < 1e-9);
    assert!((s8_healed - 90.04).abs() < 1e-9);
    assert!((s8_flaky - 82.0).abs() < 1e-9);
    assert!((s33_healed - 60.04).abs() < 1e-9);
    assert!((s33_flaky - 33.4).abs() < 1e-9);
    assert!((s_sev - 0.0).abs() < 1e-9);
    assert!(s0 > s8_healed && s8_healed > s8_flaky && s8_flaky > s33_healed && s33_healed > s33_flaky);
    assert!((calculate_drop_stability_score(f64::NAN, DropHealthTier::Healthy) - 100.0).abs() < 1e-9);
    assert!((calculate_drop_stability_score(-5.0, DropHealthTier::Healthy) - 100.0).abs() < 1e-9);
    assert_eq!(resolve_drop_severity(DropHealthTier::Healthy, 8.3), "ok");
    assert_eq!(resolve_drop_severity(DropHealthTier::Healthy, 20.0), "warn");
    assert_eq!(resolve_drop_severity(DropHealthTier::Healthy, 33.3), "warn");
    assert_eq!(resolve_drop_severity(DropHealthTier::FlakyWarn, 8.3), "warn");
    assert_eq!(resolve_drop_severity(DropHealthTier::SevereIsolate, 33.3), "bad");

    // 2. 同底盘五档严格单调性：0% > 8.3%(已自愈) > 8.3%(观察) > 33.3%(已自愈) > 33.3%(观察)
    let eval = |rate: f64, tier: DropHealthTier, delay: u32, agy: &'static str, infer_ok: bool| {
        let mut inp = base_grade_input();
        inp.delay_ms = Some(delay);
        inp.drop_rate_pct = rate;
        inp.drop_tier = tier;
        inp.agy_auth_status = agy;
        inp.agy_infer_verified = infer_ok;
        evaluate_strict_node_grade_v2(&inp)
    };
    let g0 = eval(0.0, DropHealthTier::Healthy, 153, "verified_ok", true);
    let g8_healed = eval(8.3, DropHealthTier::Healthy, 153, "verified_ok", true);
    let g8_flaky = eval(8.3, DropHealthTier::FlakyWarn, 153, "verified_ok", true);
    let g33_healed = eval(33.3, DropHealthTier::Healthy, 153, "verified_ok", true);
    let g33_flaky = eval(33.3, DropHealthTier::FlakyWarn, 153, "verified_ok", true);
    assert!(g0.score > g8_healed.score && g8_healed.score > g8_flaky.score);
    assert!(g8_flaky.score > g33_healed.score && g33_healed.score > g33_flaky.score);

    // 3. 真机 US PrivateNET 01（153ms · 8.3% 已自愈 + AGY 推理已验）：真实扣分（drop_pts < 14.0），保持灰字与固定首选
    assert!(s8_healed * crate::protocol::WEIGHT_DROP_STABILITY < 14.0);
    assert_eq!(g8_healed.drop_severity, "ok");
    assert_eq!(g8_healed.recommendation, "固定首选");
    assert!(g8_healed.score_detail.contains("含历史断连折减"));

    // 4. 真机 US PrivateNET 03（149ms · 33.3% 已自愈 + 未验 AGY）：总分封顶 <= 85、非固定首选、标黄 warn
    let us03 = eval(33.3, DropHealthTier::Healthy, 149, "", false);
    assert!(!us03.node_unusable);
    assert!(us03.score <= 85, "33.3% 历史高断连已自愈总分必须封顶 <= 85，实际 {}", us03.score);
    assert_ne!(us03.recommendation, "固定首选");
    assert_eq!(us03.recommendation, "稳定可用");
    assert_eq!(us03.drop_severity, "warn");
    assert!(us03.score_detail.contains("封顶 85 分"));
    assert!(g33_healed.score <= 85 && g33_healed.recommendation == "稳定可用");
    assert_eq!(g33_healed.drop_severity, "warn");
    assert!(g33_flaky.score <= 80 && g33_flaky.score_detail.contains("封顶 80 分"));
}

#[test]
fn v4_scoring_monotonicity_anti_spike_jitter_rank_and_sort_alignment() {
    // 1. 全维度单调性：ISP 0% > 常规机房 0% > ISP 33.3% > 常规机房 ±334ms / 跨区动态池；同区动态池(<=82) > 跨区动态池(<=78)
    let mut isp_0 = base_grade_input();
    isp_0.agy_infer_verified = false;
    isp_0.agy_auth_status = "";
    let g_isp_0 = evaluate_strict_node_grade_v2(&isp_0);

    let mut isp_legacy_quota_only = isp_0;
    isp_legacy_quota_only.agy_auth_status = "verified_ok";
    isp_legacy_quota_only.agy_infer_verified = false;
    let g_legacy_quota = evaluate_strict_node_grade_v2(&isp_legacy_quota_only);
    assert_eq!(g_legacy_quota.score, g_isp_0.score, "旧配额缓存 verified_ok && !agy_infer_verified 不得高于普通连通");

    let mut isp_infer_ok = isp_legacy_quota_only;
    isp_infer_ok.agy_infer_verified = true;
    let g_isp_infer = evaluate_strict_node_grade_v2(&isp_infer_ok);
    assert!(g_isp_infer.score > g_legacy_quota.score, "仅真实最小推理验真通过才能拿平台满分");

    let mut host_0 = isp_0;
    host_0.risk_level = "hosting";
    let g_host_0 = evaluate_strict_node_grade_v2(&host_0);
    assert_eq!(g_host_0.score, 86);
    assert_eq!(g_host_0.recommendation, "常规固定");

    let mut isp_jitter_warn = isp_0;
    isp_jitter_warn.jitter_ms = 60;
    let g_jit_warn = evaluate_strict_node_grade_v2(&isp_jitter_warn);
    assert!(g_jit_warn.score <= 88);
    assert_eq!(g_jit_warn.recommendation, "偶发抖动");

    let mut same_pool = isp_0;
    same_pool.multi_ip_pool = true;
    let g_same_pool = evaluate_strict_node_grade_v2(&same_pool);
    assert!(g_same_pool.score <= 82);
    assert_eq!(g_same_pool.recommendation, "同区动态池");

    let mut cross_pool = same_pool;
    cross_pool.ipv6_leak_risk = true;
    cross_pool.ipv6_leak_detail = "跨区分流";
    let g_cross_pool = evaluate_strict_node_grade_v2(&cross_pool);
    assert!(g_cross_pool.score <= 78);
    assert!(g_isp_0.score > g_host_0.score && g_host_0.score > g_same_pool.score && g_same_pool.score > g_cross_pool.score);

    // 2. 抗毛刺抖动算法校验
    assert_eq!(compute_real_jitter_ms(&[180, 676, 170, 172]), Some(6));
    assert!(compute_real_jitter_ms(&[100, 320, 110, 330]).unwrap() >= 150);
    assert_eq!(compute_real_jitter_ms(&[80, 90, 82]), Some(9));

    // 3. BestNodeRankKey：ISP > 机房、低抖动 > 高抖动、无历史高断连 > 历史高断连、有延迟 > 无延迟
    let base_rank = BestNodeRankInput {
        drift_count_24h: 0,
        web_cf_challenge: false,
        drop_flaky_warn: false,
        drop_rate_pct: 0.0,
        jitter_ms: 8,
        risk_level: "isp",
        gemini_status: "ok",
        agy_auth_status: "verified_ok",
        agy_infer_restricted: false,
        agy_split_cross_region: false,
        node_name: "US-ISP-01",
        claude_delay_ms: Some(150),
    };
    let mut rank_host = base_rank;
    rank_host.risk_level = "hosting";
    rank_host.claude_delay_ms = Some(90);
    let mut rank_high_jit = base_rank;
    rank_high_jit.jitter_ms = 180;
    let mut rank_hist_drop = base_rank;
    rank_hist_drop.drop_rate_pct = 25.0;
    let mut rank_no_delay = base_rank;
    rank_no_delay.claude_delay_ms = None;
    assert!(build_best_node_rank_key(&base_rank) < build_best_node_rank_key(&rank_host));
    assert!(build_best_node_rank_key(&rank_host) < build_best_node_rank_key(&rank_high_jit));
    assert!(build_best_node_rank_key(&base_rank) < build_best_node_rank_key(&rank_hist_drop));
    assert!(build_best_node_rank_key(&base_rank) < build_best_node_rank_key(&rank_no_delay));

    // 4. sort_nodes_by_region_speed_score：同区内安全分优先于延迟
    let mut items = vec![
        NodeItem { name: "US-Fast-LowScore".into(), region_code: "US".into(), score: 78, delay_ms: Some(80), ..Default::default() },
        NodeItem { name: "US-Slow-HighScore".into(), region_code: "US".into(), score: 98, delay_ms: Some(180), ..Default::default() },
    ];
    sort_nodes_by_region_speed_score(&mut items, "US-Current");
    assert_eq!(items[0].name, "US-Slow-HighScore");
}

#[test]
fn score02_strict_purity_grading_rewards_pure_fixed_and_caps_rotating_or_unverified() {
    let g_isp = evaluate_strict_node_grade(
        "🇺🇸美国|原生住宅静态", 84, Some(175), true, false, false, "ok", "ok", true, false,
        "isp", false, false, false, "", 0,
    );
    assert!(!g_isp.node_unusable);
    assert!(g_isp.ip_delta > 0 && g_isp.attr_delta > 0, "ISP + 固定单 IP 应均为正向加分");
    assert!(g_isp.score >= 94, "固定单 IP ISP 节点得分应 >= 94，实际 {}", g_isp.score);
    assert_eq!(g_isp.recommendation, "固定首选");

    let g_fixed = evaluate_strict_node_grade(
        "🇯🇵日本|东京专线01", 86, Some(140), true, false, false, "ok", "ok", true, false,
        "hosting", false, false, false, "", 0,
    );
    assert!(!g_fixed.node_unusable);
    assert_eq!(g_fixed.score, 86, "固定单 IP 常规机房得分应封顶 86，实际 {}", g_fixed.score);
    assert_eq!(g_fixed.recommendation, "常规固定");

    let g_unv = evaluate_strict_node_grade(
        "🇸🇬狮城1|高速节点", 96, Some(45), false, false, false, "unknown", "unknown", false, false,
        "unknown", false, false, false, "", 0,
    );
    assert!(!g_unv.node_unusable);
    assert!(g_unv.score <= 80, "未核验节点得分必须 <= 80，实际 {}", g_unv.score);
    assert_eq!(g_unv.recommendation, "待深度核验");
    assert!(g_isp.score > g_fixed.score && g_fixed.score > g_unv.score);

    let samples_us_tw_pool = vec![
        ("2602:fa4f:1d9:fc0f::5117".to_string(), "TW".to_string()),
        ("2602:fa4f:1cb:609e::80f3".to_string(), "TW".to_string()),
    ];
    let summary = summarize_claude_trace_samples(&samples_us_tw_pool, "US").unwrap();
    assert!(summary.multi_ip_pool && summary.sample_count == 2 && summary.split_risk);
    assert!(summary.split_detail.contains("跨区分流"));

    let g_pool = evaluate_strict_node_grade(
        "🇺🇸美国1|流媒体AI", 92, Some(120), true, false, false, "ok", "ok", true, false,
        "hosting", false, summary.multi_ip_pool, summary.split_risk, &summary.split_detail, 0,
    );
    assert!(!g_pool.node_unusable);
    assert!(g_pool.attr_delta < 0, "跨区动态解锁池出口属性修正应为负分");
    assert!(
        (68..=78).contains(&g_pool.score) && g_pool.score < g_fixed.score,
        "新五维权重下合规动态解锁池（机房）应落在 68~78 且严格低于固定单 IP 机房，实际 {} vs {}",
        g_pool.score,
        g_fixed.score
    );
    assert_eq!(g_pool.recommendation, "合规动态池");

    let g_hk = evaluate_strict_node_grade(
        "🇺🇸美国|异常双栈", 90, Some(110), true, false, false, "ok", "ok", true, false,
        "hosting", false, false, true, "Claude 出口落入禁区 HK", 0,
    );
    assert!(g_hk.node_unusable && g_hk.score <= 25 && g_hk.recommendation == "双栈禁区不可用");
}

#[test]
fn p1_1_exit_probe_evidence_completeness_covers_all_five_audit_scenarios() {
    // 国码校验纯函数
    assert!(is_valid_non_blocked_country_code("US"));
    assert!(is_valid_non_blocked_country_code("jp"));
    assert!(!is_valid_non_blocked_country_code(""));
    assert!(!is_valid_non_blocked_country_code("GL"));
    assert!(!is_valid_non_blocked_country_code("XX"));
    assert!(!is_valid_non_blocked_country_code("HK"));
    assert!(!is_valid_non_blocked_country_code("CN"));
    assert!(!is_valid_non_blocked_country_code("USA"));

    // 场景 1：0 个有效 IP，multi_ip_pool=false，AGY 国家为空 -> 绝不算已验证、出口不得满分、封顶 <=86、不给固定首选
    assert!(summarize_claude_trace_samples(&[], "US").is_none());
    let mut s1 = base_grade_input();
    s1.exit_trace_success_count = 0;
    s1.agy_country_known = false;
    let g1 = evaluate_strict_node_grade_v2(&s1);
    assert!(g1.score <= 86, "0 次采样必须封顶 <=86，实际 {}", g1.score);
    assert_eq!(g1.recommendation, "出口待复核");
    assert_ne!(g1.recommendation, "固定首选");
    assert!(g1.score_detail.contains("出口固定/分流 18.2/28"), "0 次采样出口子分应为 65*0.28=18.2，实际 {}", g1.score_detail);
    assert!(!is_exit_integrity_verified(false, false, false, false, 0, 0, false, false, "ok", 0, "isp"));

    // 场景 2：1 次成功采样（1 个不同 IP），AGY 国家为空 -> 区分成功轮次(1)与去重 IP 数(1)，AGY 未知单列、封顶 <=86
    let one_sample = vec![("38.190.1.10".to_string(), "US".to_string())];
    let sum2 = summarize_claude_trace_samples(&one_sample, "US").unwrap();
    assert!(!sum2.multi_ip_pool && sum2.sample_count == 1 && sum2.success_rounds == 1);
    let mut s2 = base_grade_input();
    s2.exit_trace_success_count = sum2.success_rounds;
    s2.agy_country_known = is_valid_non_blocked_country_code("");
    let g2 = evaluate_strict_node_grade_v2(&s2);
    assert!(g2.score <= 86, "1 次采样+AGY未知必须封顶 <=86，实际 {}", g2.score);
    assert_eq!(g2.recommendation, "出口待复核");
    assert!(g2.score_detail.contains("出口固定/分流 21.8/28"), "1..=2 次采样出口子分应为 78*0.28=21.8，实际 {}", g2.score_detail);
    assert!(!is_exit_integrity_verified(false, false, false, false, 1, 1, false, false, "ok", 0, "isp"));

    // 场景 3：1 个不同 IP + AGY JP（常规 US） -> 保持 AGY 跨区分流，exit_integrity_verified=false
    let split_jp = is_agy_split_cross_region("US", "JP");
    assert!(split_jp);
    let mut s3 = base_grade_input();
    s3.exit_trace_success_count = 1;
    s3.agy_country_known = is_valid_non_blocked_country_code("JP");
    s3.agy_split_cross_region = split_jp;
    let g3 = evaluate_strict_node_grade_v2(&s3);
    assert_eq!(g3.recommendation, "AGY 跨区分流");
    assert!(!is_exit_integrity_verified(false, false, true, true, 1, 1, false, false, "ok", 0, "isp"));

    // 场景 4：2 个不同 IP（动态轮询池）+ AGY US -> 保持动态轮询池，exit_integrity_verified=false
    let pool_samples = vec![
        ("38.190.1.10".to_string(), "US".to_string()),
        ("38.190.2.20".to_string(), "US".to_string()),
    ];
    let sum4 = summarize_claude_trace_samples(&pool_samples, "US").unwrap();
    assert!(sum4.multi_ip_pool && sum4.sample_count == 2 && sum4.success_rounds == 2);
    let mut s4 = base_grade_input();
    s4.multi_ip_pool = true;
    s4.exit_trace_success_count = sum4.success_rounds;
    s4.agy_country_known = is_valid_non_blocked_country_code("US");
    let g4 = evaluate_strict_node_grade_v2(&s4);
    assert_eq!(g4.recommendation, "同区动态池");
    assert!(g4.score <= 82);
    assert!(!is_exit_integrity_verified(true, false, false, true, 2, 2, false, false, "ok", 0, "isp"));

    // 场景 5：3 次成功且同 IP + AGY US + 其余证据齐全 -> 完整通过、出口拿满分 28.0/28、授予固定首选
    let three_same = vec![
        ("38.190.1.10".to_string(), "US".to_string()),
        ("38.190.1.10".to_string(), "US".to_string()),
        ("38.190.1.10".to_string(), "US".to_string()),
    ];
    let sum5 = summarize_claude_trace_samples(&three_same, "US").unwrap();
    assert!(!sum5.multi_ip_pool && sum5.sample_count == 1 && sum5.success_rounds == 3);
    let mut s5 = base_grade_input();
    s5.exit_trace_success_count = sum5.success_rounds;
    s5.agy_country_known = is_valid_non_blocked_country_code("US");
    let g5 = evaluate_strict_node_grade_v2(&s5);
    assert!(g5.score_detail.contains("出口固定/分流 28.0/28"), "完整证据出口应拿满分 28.0/28，实际 {}", g5.score_detail);
    assert_eq!(g5.recommendation, "固定首选");
    assert!(g5.score > g2.score && g2.score > g1.score);
    assert!(is_exit_integrity_verified(false, false, false, true, 3, 1, false, false, "ok", 0, "isp"));
    // 3 次成功但 AGY 国码空仍不通过唯一真源且出口子分不得满分
    assert!(!is_exit_integrity_verified(false, false, false, false, 3, 1, false, false, "ok", 0, "isp"));
    let mut s5_no_agy = s5;
    s5_no_agy.agy_country_known = false;
    let g5_no_agy = evaluate_strict_node_grade_v2(&s5_no_agy);
    assert!(g5_no_agy.score <= 86 && g5_no_agy.recommendation == "出口待复核");
}

#[test]
fn p1_2_jitter_eliminates_fake_4ms_and_unmeasured_free_full_score_while_preserving_real_zero() {
    // 0 样本与 1 样本绝不伪造 4ms 假抖动，来源必须为 "none"
    assert_eq!(resolve_node_jitter(&[], &[]), (0, 0, "none"));
    assert_eq!(resolve_node_jitter(&[142], &[]), (0, 1, "none"));
    assert_eq!(resolve_node_jitter(&[], &[142]), (0, 1, "none"));
    assert_eq!(resolve_node_jitter(&[142], &[145]), (0, 1, "none"));

    // 真实 2+ 样本按来源输出（含真实 0ms 零抖动）
    assert_eq!(resolve_node_jitter(&[150, 150], &[]), (0, 2, "probe"));
    assert_eq!(resolve_node_jitter(&[150, 160, 152], &[80, 200]), (9, 3, "probe"));
    assert_eq!(resolve_node_jitter(&[150], &[100, 120]), (10, 2, "mihomo"));
    assert_eq!(resolve_node_jitter(&[], &[120, 120]), (0, 2, "mihomo"));

    // 评分验证：jitter_sample_count < 2 时抖动子分取中性 55 分（不白拿 100 分），真实 2+ 样本 0ms 保留 100 满分
    let mut no_sample = base_grade_input();
    no_sample.jitter_ms = 0;
    no_sample.jitter_sample_count = 0;
    let g_zero_sample = evaluate_strict_node_grade_v2(&no_sample);

    let mut one_sample = no_sample;
    one_sample.jitter_sample_count = 1;
    let g_one_sample = evaluate_strict_node_grade_v2(&one_sample);

    let mut real_zero_jitter = no_sample;
    real_zero_jitter.jitter_sample_count = 3;
    let g_real_zero = evaluate_strict_node_grade_v2(&real_zero_jitter);

    assert_eq!(g_zero_sample.score, g_one_sample.score);
    assert!(
        g_real_zero.score > g_zero_sample.score,
        "真实 2+ 样本 0ms 抖动 ({}) 必须高于无样本中性分 ({})",
        g_real_zero.score,
        g_zero_sample.score
    );
    // 150ms 延迟 -> lat_sub = 88.0 -> 5.28；jit_sub=55 -> 3.30 => 8.6/12 vs jit_sub=100 -> 6.00 => 11.3/12
    assert!(g_zero_sample.score_detail.contains("延迟抖动 8.6/12"), "无样本延迟抖动应为 8.6/12，实际 {}", g_zero_sample.score_detail);
    assert!(g_real_zero.score_detail.contains("延迟抖动 11.3/12"), "真实 0ms 抖动延迟抖动应为 11.3/12，实际 {}", g_real_zero.score_detail);

    // 历史 JSON 缺省新字段向下兼容反序列化
    let legacy_verified = r#"{
        "countryCode":"US","maskedIp":"38.190.xx.xx","asnOrg":"ISP","asnPurity":"ISP 住宅",
        "riskLevel":"isp","riskDetail":"","blockedCountry":false,"claudeStatus":"ok","claudeLabel":"Claude ✓",
        "geminiStatus":"ok","geminiLabel":"AGY 连通","cfBlocked":false,"webCfChallenge":false,
        "claudeDelayMs":120,"verifiedAtUnix":1800000000
    }"#;
    let rec: VerifiedNodeRecord = serde_json::from_str(legacy_verified).expect("旧 VerifiedNodeRecord JSON 必须兼容");
    assert_eq!(rec.exit_trace_success_count, 0);
}
