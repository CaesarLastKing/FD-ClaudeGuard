//! v0.5.28 域 B（节点与 Mihomo）B1 ~ B12 系统性修复回归测试。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::agy_infer_guard::{
    clear_infer_restriction_in_store, lookup_active_restriction_in_store,
    lookup_active_restriction_with_hash_in_store, record_infer_restriction_in_store,
    record_infer_restriction_with_hash_in_store, AgyInfer400Hit, AgyInferRestrictionRecord,
    AgyInferRestrictionStore,
};
use super::agy_infer_hash::{
    apply_geo_observation_to_stability_entry, compute_exit_ip_hash, is_verified_record_fresh,
    partition_infer_hits_by_switch_window, sha256_bytes,
};
use super::clash_dir::{resolve_with_singleflight_cache, run_command_stdout_with_timeout};
use super::endpoint_probe::{
    clear_cached_endpoint_in, pipe_probe_result_to_outcome, read_cached_endpoint_from,
    write_cached_endpoint_to, CandidateProbeOutcome, DISCOVERED_ENDPOINT_CACHE_TTL,
};
use super::gpt_probe::{
    apply_live_dual_ai_to_record_with_force, dual_ai_from_verified_record,
    merge_dual_ai_into_maps_guarded, unknown_dual_ai_result,
};
use super::node_health_policy::{
    evaluate_strict_node_grade_v2, is_exit_integrity_verified,
    should_accept_dual_ai_disk_merge_with_claude_ts, DropHealthTier, NodeGradeInput,
};
use super::pipe_client::PipeProbeError;
use super::{
    classify_claude_probe_response, classify_preflight_claude_probe_status,
    count_24h_landing_drifts, merge_claude_probe_into_maps,
    pick_best_verified_node_from_snapshots, sanitize_stability_map, ClaudeProbeMergeInput,
    DualAiProbeResult, MihomoEndpoint, NodeStabilityRecord, VerifiedNodeRecord,
    CURRENT_PROBE_SCHEMA_VERSION,
};

fn make_verified_record(
    claude_status: &str,
    cf_blocked: bool,
    verified_at_unix: i64,
    exit_trace_success_count: u8,
) -> VerifiedNodeRecord {
    VerifiedNodeRecord {
        country_code: "US".into(),
        masked_ip: "38.190.xx.xx".into(),
        asn_org: "TestISP".into(),
        asn_purity: "ISP 住宅".into(),
        risk_level: "isp".into(),
        risk_detail: "无代理标记".into(),
        blocked_country: false,
        claude_status: claude_status.into(),
        claude_label: match claude_status {
            "cf_403" => "Claude 拉黑",
            "blocked" => "落地禁区",
            "ok" => "Claude ✓",
            _ => "Claude 待测",
        }
        .into(),
        claude_probe_detail: String::new(),
        gemini_status: "ok".into(),
        gemini_label: "AGY 连通".into(),
        agy_country_code: "US".into(),
        gpt_status: "ok".into(),
        gpt_label: "GPT ✓".into(),
        gpt_probe_detail: String::new(),
        cf_blocked,
        web_cf_challenge: false,
        claude_delay_ms: Some(95),
        multi_ip_pool: false,
        multi_ip_sample_count: 1,
        exit_trace_success_count,
        ipv6_leak_risk: false,
        ipv6_leak_detail: String::new(),
        verified_at_unix,
        ai_probed_at_unix: verified_at_unix,
        probe_schema_version: CURRENT_PROBE_SCHEMA_VERSION,
        consecutive_offline_rounds: 0,
    }
}

/// B1：强制复测全部超时得无 HTTP 响应的 `unknown`，绝不得覆盖磁盘上已有的 `cf_403`/`blocked` 结论，也不得刷新时间戳；各平台独立合并。
#[test]
fn b1_timeout_unknown_never_overwrites_definite_disk_verdict_or_timestamp_and_merges_per_platform() {
    let mut disk_map = HashMap::new();
    let mut stab_map = HashMap::new();
    let base_ts = 1_800_000_000i64;
    let cf_rec = make_verified_record("cf_403", true, base_ts, 3);
    disk_map.insert("US-CF-Blocked".into(), cf_rec.clone());

    let timeout_unknown = unknown_dual_ai_result("连接 api.anthropic.com 超时 (>6s)");
    let (accepted, _, effective) = merge_dual_ai_into_maps_guarded(
        &mut disk_map,
        Some(&mut stab_map),
        "US-CF-Blocked",
        base_ts + 600,
        base_ts + 605,
        cf_rec.clone(),
        &timeout_unknown,
        None,
        true,
    );
    assert!(!accepted, "全平台无响应 unknown 不得触发落盘覆盖");
    let kept = effective.expect("应返回磁盘原记录");
    assert_eq!(kept.claude_status, "cf_403");
    assert!(kept.cf_blocked);
    assert_eq!(kept.gemini_status, "ok");
    assert_eq!(kept.gpt_status, "ok");
    assert_eq!(kept.verified_at_unix, base_ts, "无响应 unknown 不得刷新时间戳");

    // 同理保护 blocked 结论
    let mut blocked_rec = make_verified_record("blocked", true, base_ts, 3);
    assert!(!apply_live_dual_ai_to_record_with_force(
        &mut blocked_rec,
        &timeout_unknown,
        base_ts + 500,
        true
    ));
    assert_eq!(blocked_rec.claude_status, "blocked");
    assert!(blocked_rec.cf_blocked);
    assert_eq!(blocked_rec.verified_at_unix, base_ts);

    // 各平台独立合并：仅 GPT 有新响应（restricted），Claude 与 AGY 超时 unknown → 只更新 GPT，保留 Claude=cf_403 与 AGY=ok
    let mut partial_live = unknown_dual_ai_result("Claude 超时");
    partial_live.gpt_status = "restricted".into();
    partial_live.gpt_label = "GPT 限区".into();
    partial_live.gpt_probe_detail = "region denied".into();
    let mut rec_partial = cf_rec;
    assert!(apply_live_dual_ai_to_record_with_force(
        &mut rec_partial,
        &partial_live,
        base_ts + 700,
        true
    ));
    assert_eq!(rec_partial.claude_status, "cf_403", "Claude 超时不得洗白 cf_403");
    assert!(rec_partial.cf_blocked);
    assert_eq!(rec_partial.gemini_status, "ok", "AGY 超时不得覆盖已有 ok");
    assert_eq!(rec_partial.agy_country_code, "US");
    assert_eq!(rec_partial.gpt_status, "restricted", "有明确响应的 GPT 字段应独立更新");
}

/// B3：采样失败一次（`exit_trace_success_count = 2`）落盘 schema 版本仍为当前结构版本（3）不丢可见性，但不得获得完整评分与最优排序优先权。
#[test]
fn b3_incomplete_trace_keeps_current_schema_but_caps_grade_and_ranks_below_complete() {
    let now = 1_800_000_000i64;
    let complete = make_verified_record("ok", false, now, 3);
    let incomplete = make_verified_record("ok", false, now, 2);

    assert_eq!(incomplete.probe_schema_version, CURRENT_PROBE_SCHEMA_VERSION);
    assert!(!is_exit_integrity_verified(
        false, false, false, true, incomplete.exit_trace_success_count, 1, false, false, "ok", 0, "isp"
    ));

    let mk_grade = |trace_cnt: u8| {
        evaluate_strict_node_grade_v2(&NodeGradeInput {
            node_name: "US-ISP-01",
            raw_score: 96,
            delay_ms: Some(80),
            jitter_ms: 4,
            drop_rate_pct: 0.0,
            has_fresh_verified: true,
            asn_verified_blocked: false,
            cf_blocked: false,
            claude_status: "ok",
            gemini_status: "ok",
            agy_auth_status: "",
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
            exit_trace_success_count: trace_cnt,
            agy_country_known: true,
            jitter_sample_count: 3,
        })
    };
    let g_complete = mk_grade(3);
    let g_incomplete = mk_grade(2);
    assert!(g_incomplete.score <= 86, "采样不完整记录必须封顶 <= 86，实得 {}", g_incomplete.score);
    assert!(g_complete.score > g_incomplete.score);
    assert_eq!(g_incomplete.recommendation, "出口待复核");

    // 自动选优时：即使不完整节点延迟更低，也必须排在完整节点之后
    let mut incomplete_faster = incomplete;
    incomplete_faster.claude_delay_ms = Some(30);
    let mut complete_slower = complete;
    complete_slower.claude_delay_ms = Some(120);
    let cands = vec!["US-Incomplete-Fast".to_string(), "US-Complete-Slow".to_string()];
    let picked = pick_best_verified_node_from_snapshots(
        &cands,
        None,
        None,
        now,
        |n| match n {
            "US-Incomplete-Fast" => Some(incomplete_faster.clone()),
            "US-Complete-Slow" => Some(complete_slower.clone()),
            _ => None,
        },
        |_| String::new(),
        |_, _| false,
    );
    assert_eq!(picked.as_deref(), Some("US-Complete-Slow"));
}

/// B4：只复测 Claude 时单独记录 `claude_verified_at_unix`，绝不续期整条深测记录的 `verified_at_unix` 72h TTL。
#[test]
fn b4_claude_only_probe_does_not_renew_full_deep_record_ttl() {
    let deep_ts = 1_800_000_000i64;
    let claude_reprobe_ts = deep_ts + 36 * 3600;
    let mut disk_map = HashMap::new();
    let mut stab_map = HashMap::new();
    disk_map.insert("US-Node-01".into(), make_verified_record("ok", false, deep_ts, 3));

    let (accepted, stab_dirty, snap) = merge_claude_probe_into_maps(
        &mut disk_map,
        Some(&mut stab_map),
        &ClaudeProbeMergeInput {
            node_name: "US-Node-01",
            probe_ts: claude_reprobe_ts,
            now_secs: claude_reprobe_ts,
            claude_status: "cf_challenge",
            claude_label: "Claude 弹盾",
            cf_blocked: false,
            web_cf_challenge: true,
            blocked_country: false,
            delay_ms: Some(110),
        },
    );
    assert!(accepted);
    assert!(stab_dirty);
    let rec = snap.expect("应更新已有磁盘记录");
    assert_eq!(rec.claude_status, "cf_challenge");
    assert!(rec.web_cf_challenge);
    assert_eq!(
        rec.verified_at_unix, deep_ts,
        "只复测 Claude 绝不得续期整条深测记录的 verified_at_unix"
    );
    assert_eq!(
        stab_map.get("US-Node-01").unwrap().claude_verified_at_unix,
        claude_reprobe_ts,
        "Claude 探测时间必须独立记录"
    );

    // 乱序更早的 Claude 探针必须被独立时间戳单调护栏拒绝
    assert!(!should_accept_dual_ai_disk_merge_with_claude_ts(
        disk_map.get("US-Node-01"),
        claude_reprobe_ts - 60,
        "ok",
        Some(0),
        Some(claude_reprobe_ts),
    ));
}

/// B6：重启清洗改为一次性迁移，不删掉已确认的真实跨国漂移；旧版孤立交替毛刺仍被清洗。
#[test]
fn b6_sanitize_stability_map_preserves_confirmed_cross_country_drift_across_restarts() {
    let mut map = HashMap::new();
    // 1) 已确认真实跨国漂移（连续 2 次异国 + 已迁移打标）在重启清洗中必须完整保留
    map.insert(
        "🇦🇺澳大利亚|原生".to_string(),
        NodeStabilityRecord {
            landing_history: vec![
                (1000, "AU:172.105.xx.xx".into()),
                (1100, "SG:45.76.xx.xx".into()),
                (1200, "SG:45.76.xx.xx".into()),
            ],
            legacy_glitch_sanitized: true,
            ..Default::default()
        },
    );
    assert!(!sanitize_stability_map(&mut map));
    let au = map.get("🇦🇺澳大利亚|原生").unwrap();
    assert_eq!(au.landing_history.len(), 3);
    assert_eq!(count_24h_landing_drifts(&au.landing_history, 1500), 1);

    // 2) 未迁移旧数据中同时包含禁区国漂移与连续 2 次异国时，仅清洗孤立非禁区毛刺，保留真实跨国与禁区
    let mut legacy_map = HashMap::new();
    legacy_map.insert(
        "🇺🇸美国|原生".to_string(),
        NodeStabilityRecord {
            landing_history: vec![
                (1000, "US:1.1.xx.xx".into()),
                (1050, "KR:2.2.xx.xx".into()), // 孤立毛刺 -> 清洗
                (1100, "US:1.1.xx.xx".into()),
                (1200, "HK:3.3.xx.xx".into()), // 禁区漂移 -> 必须保留
                (1300, "JP:4.4.xx.xx".into()), // 连续两次 JP -> 真实跨国，必须保留
                (1400, "JP:4.4.xx.xx".into()),
            ],
            legacy_glitch_sanitized: false,
            ..Default::default()
        },
    );
    assert!(sanitize_stability_map(&mut legacy_map));
    let us = legacy_map.get("🇺🇸美国|原生").unwrap();
    assert!(us.legacy_glitch_sanitized);
    assert!(!us.landing_history.iter().any(|(_, s)| s.starts_with("KR:")));
    assert!(us.landing_history.iter().any(|(_, s)| s.starts_with("HK:")));
    assert_eq!(us.landing_history.iter().filter(|(_, s)| s.starts_with("JP:")).count(), 2);
}

/// B7：未断联手动换节点时，早于旧节点确认时间的 400 归旧节点，切换模糊窗丢弃，仅晚于切换观测时间的归新节点。
#[test]
fn b7_partition_infer_hits_by_switch_window_prevents_misattribution_to_new_node() {
    let mk_hit = |ts: i64, tag: &str| {
        (
            AgyInfer400Hit {
                seen_unix: ts,
                reason: tag.into(),
                source_file: "acp.log".into(),
            },
            (PathBuf::from("acp.log"), ts / 60),
        )
    };
    let hits = vec![
        mk_hit(1000, "before_switch_old_node"),
        mk_hit(1008, "ambiguous_during_switch"),
        mk_hit(1015, "exact_switch_observed_ts"),
        mk_hit(1022, "after_switch_new_node"),
    ];
    let part = partition_infer_hits_by_switch_window(
        hits,
        Some("US-Old-01"),
        Some(1000),
        Some(1015),
    );
    assert_eq!(part.for_prev_node.len(), 1);
    assert_eq!(part.for_prev_node[0].0.seen_unix, 1000);
    assert_eq!(part.ambiguous_discarded, 2, "(prev_ts, switch_ts] 内均须 Fail-Closed 丢弃");
    assert_eq!(part.for_current_node.len(), 1);
    assert_eq!(part.for_current_node[0].0.seen_unix, 1022);
}

/// B8：SHA-256 校验、完整 IP 哈希索引隔离同 /16 节点、绝不落明文、同时兼容旧存储脱敏键。
#[test]
fn b8_exit_ip_hash_isolates_slash16_stores_no_plaintext_and_reads_legacy_store() {
    // 1. 标准 SHA-256("abc") RFC 测试向量核验
    let digest = sha256_bytes(b"abc");
    assert_eq!(
        format!("{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3]),
        "ba7816bf"
    );

    // 2. IPv6 规范化一致，脱敏值返回 None
    assert_eq!(
        compute_exit_ip_hash("2001:0db8::0001"),
        compute_exit_ip_hash("2001:db8::1")
    );
    assert_eq!(compute_exit_ip_hash("38.190.xx.xx"), None);
    assert_eq!(compute_exit_ip_hash("38.190.*.*"), None);

    // 3. 脱敏值写入时不进入 by_ip（绝不连坐整个 /16）
    let mut store = AgyInferRestrictionStore::default();
    let t0 = 1_800_000_000i64;
    record_infer_restriction_in_store(&mut store, "US-A", "38.190.xx.xx", "400", t0);
    assert!(store.by_ip.is_empty(), "脱敏值绝不得写入 by_ip 连坐 /16");
    assert!(lookup_active_restriction_in_store(&store, "US-B", "38.190.xx.xx", t0 + 10).is_none());

    // 4. 完整 IP 哈希写入：不落明文、同 IP 关联、同 /16 不同 IP 隔离
    let h1 = compute_exit_ip_hash("38.190.1.10").unwrap();
    let h2 = compute_exit_ip_hash("38.190.2.20").unwrap();
    assert_ne!(h1, h2);
    let rec = record_infer_restriction_with_hash_in_store(
        &mut store,
        "US-Full-1",
        "38.190.1.10",
        None,
        "400",
        t0,
    );
    assert_eq!(rec.exit_ip, "38.190.xx.xx");
    assert_eq!(rec.exit_ip_hash, h1);
    let serialized = serde_json::to_string(&store).unwrap();
    assert!(!serialized.contains("38.190.1.10"), "持久化 JSON 绝不得出现明文 IP");
    assert!(lookup_active_restriction_with_hash_in_store(
        &store,
        "US-Peer-Same",
        "38.190.xx.xx",
        Some(&h1),
        t0 + 60
    )
    .is_some());
    assert!(lookup_active_restriction_with_hash_in_store(
        &store,
        "US-Peer-DiffSlash16",
        "38.190.xx.xx",
        Some(&h2),
        t0 + 60
    )
    .is_none());

    // 5. 兼容读取旧版存储（by_ip 中存在旧脱敏键且 exit_ip_hash 为空）
    let mut legacy_store = AgyInferRestrictionStore::default();
    legacy_store.by_ip.insert(
        "45.10.xx.xx".into(),
        AgyInferRestrictionRecord {
            node_name: "JP-Legacy".into(),
            exit_ip: "45.10.xx.xx".into(),
            exit_ip_hash: String::new(),
            reason: "legacy 400".into(),
            last_seen_unix: t0,
            hit_count: 1,
        },
    );
    assert!(lookup_active_restriction_in_store(&legacy_store, "JP-Other", "45.10.xx.xx", t0 + 10).is_some());
    assert!(clear_infer_restriction_in_store(&mut legacy_store, "JP-Legacy", "45.10.xx.xx"));
    assert!(legacy_store.by_ip.is_empty());
}

/// B9：非 CF 403 精细分类：明确地区/请求被拒判 `blocked`，其他 403 判 `unknown`（可推翻 `ok` 但不洗白 `blocked`/`cf_403`），401 仍 `ok`。
#[test]
fn b9_non_cf_403_classification_and_merge_rules() {
    assert_eq!(
        classify_claude_probe_response(401, r#"{"error":{"type":"authentication_error"}}"#),
        ("ok", "Claude ✓", false)
    );
    assert_eq!(
        classify_claude_probe_response(403, "Attention Required! Cloudflare CF-Ray: 12345"),
        ("cf_403", "Claude 拉黑", true)
    );
    assert_eq!(
        classify_claude_probe_response(
            403,
            r#"{"type":"error","error":{"type":"forbidden","message":"Request not allowed"}}"#
        ),
        ("blocked", "落地禁区", true)
    );
    assert_eq!(
        classify_claude_probe_response(403, "Claude is not available in your country"),
        ("blocked", "落地禁区", true)
    );
    assert_eq!(
        classify_claude_probe_response(403, r#"{"error":{"message":"unexpected gateway 403"}}"#),
        ("unknown", "Claude 待测", false)
    );

    // 有 HTTP 响应的 unknown（claude_delay_ms = Some(85)）：可推翻旧的 ok
    let http_unknown = DualAiProbeResult {
        claude_status: "unknown".into(),
        claude_label: "Claude 待测".into(),
        claude_probe_detail: "Anthropic 返回未归类 HTTP 403 (85ms)".into(),
        gemini_status: "unknown".into(),
        gemini_label: "AGY 待测".into(),
        agy_country_code: String::new(),
        gpt_status: "unknown".into(),
        gpt_label: "GPT 待测".into(),
        gpt_probe_detail: String::new(),
        cf_blocked: false,
        web_cf_challenge: false,
        claude_delay_ms: Some(85),
        verified_at_unix: 2000,
        probed_at_ms: 2_000_000,
        probed_at: Instant::now(),
    };
    let mut ok_rec = make_verified_record("ok", false, 1000, 3);
    assert!(apply_live_dual_ai_to_record_with_force(&mut ok_rec, &http_unknown, 2000, false));
    assert_eq!(ok_rec.claude_status, "unknown", "有 HTTP 响应的 unknown 应推翻旧的 ok");

    // 但绝不得洗白旧的 blocked 或 cf_403
    let mut cf_rec = make_verified_record("cf_403", true, 1000, 3);
    assert!(!apply_live_dual_ai_to_record_with_force(&mut cf_rec, &http_unknown, 2000, true));
    assert_eq!(cf_rec.claude_status, "cf_403");
    assert!(cf_rec.cf_blocked);

    let mut blocked_rec = make_verified_record("blocked", true, 1000, 3);
    assert!(!apply_live_dual_ai_to_record_with_force(&mut blocked_rec, &http_unknown, 2000, true));
    assert_eq!(blocked_rec.claude_status, "blocked");
}

/// B10：单飞合并保证并发冷启动只探测一次；外部子进程超时硬杀且快速返回 Err。
#[test]
fn b10_clash_dir_singleflight_deduplicates_concurrent_probes_and_enforces_timeout() {
    let tmp = tempfile::tempdir().expect("create temp dir");
    let expected = tmp.path().to_path_buf();
    let cache = Arc::new(Mutex::new((None, None)));
    let sf = Arc::new(Mutex::new(()));
    let calls = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&cache);
        let s = Arc::clone(&sf);
        let cnt = Arc::clone(&calls);
        let exp = expected.clone();
        handles.push(std::thread::spawn(move || {
            resolve_with_singleflight_cache(&c, &s, Duration::from_secs(30), || {
                cnt.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(80));
                Some(exp)
            })
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap().as_deref(), Some(expected.as_path()));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "单飞锁必须保证 4 个并发调用仅执行 1 次真实探测");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = crate::config::system_command("cmd");
        cmd.creation_flags(0x0800_0000)
            .args(["/C", r"%SystemRoot%\System32\ping.exe -n 6 127.0.0.1 >nul"]);
        let t0 = Instant::now();
        let res = run_command_stdout_with_timeout(&mut cmd, Duration::from_millis(200), "test_timeout");
        assert!(res.is_err(), "超长子进程必须超时中止返回 Err");
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "超时强杀必须快速结束而非等待 5 秒: {:?}",
            t0.elapsed()
        );
    }
}

/// B11：成功端点短时缓存命中、过期失效、失败立即失效，同时保留命名管道打开期错误码语义。
#[test]
fn b11_endpoint_cache_ttl_invalidation_and_pipe_open_error_semantics() {
    let slot = Mutex::new(None);
    let t0 = Instant::now();
    let ep = MihomoEndpoint::NamedPipe(r"\\.\pipe\verge-mihomo-test".into());
    write_cached_endpoint_to(&slot, ep.clone(), t0);

    // 有效期内命中缓存
    assert_eq!(
        read_cached_endpoint_from(&slot, t0 + Duration::from_secs(1), DISCOVERED_ENDPOINT_CACHE_TTL),
        Some(ep.clone())
    );
    // 超出 TTL 自动过期
    assert_eq!(
        read_cached_endpoint_from(&slot, t0 + DISCOVERED_ENDPOINT_CACHE_TTL, DISCOVERED_ENDPOINT_CACHE_TTL),
        None
    );
    // 失败立即失效
    clear_cached_endpoint_in(&slot);
    assert_eq!(
        read_cached_endpoint_from(&slot, t0 + Duration::from_millis(100), DISCOVERED_ENDPOINT_CACHE_TTL),
        None
    );

    // 保留打开期错误码语义：ConfirmedNotFound -> ConfirmedAbsent，其他错误 -> Indeterminate
    assert_eq!(
        pipe_probe_result_to_outcome(r"\\.\pipe\x".into(), Err(PipeProbeError::ConfirmedNotFound)),
        CandidateProbeOutcome::ConfirmedAbsent
    );
    assert_eq!(
        pipe_probe_result_to_outcome(
            r"\\.\pipe\x".into(),
            Err(PipeProbeError::Indeterminate("pipe_busy".into()))
        ),
        CandidateProbeOutcome::Indeterminate("pipe_busy".into())
    );
}

/// 返工 1 & 2（B4）：AI 复测绝不改写深测 `verified_at_unix`，离线短 TTL 按 Claude 探测时间算且受 72h 深测上限约束。
#[test]
fn b4_rework_ai_reprobe_preserves_deep_ts_and_offline_short_ttl_uses_claude_ts() {
    let deep_ts = 1_800_000_000i64;
    let mut rec = make_verified_record("ok", false, deep_ts, 3);
    // 1. 仅 Claude 返回新结果（force_reprobe=true）也不得改写 verified_at_unix
    let mut claude_only = unknown_dual_ai_result("");
    claude_only.claude_status = "cf_challenge".into();
    claude_only.claude_label = "Claude 弹盾".into();
    claude_only.web_cf_challenge = true;
    let ai_ts = deep_ts + 5 * 3600;
    assert!(apply_live_dual_ai_to_record_with_force(&mut rec, &claude_only, ai_ts, true));
    assert_eq!(rec.verified_at_unix, deep_ts, "AI 复测不得续期深测 verified_at_unix");
    assert_eq!(rec.ai_probed_at_unix, ai_ts);
    let dual = dual_ai_from_verified_record(&rec);
    assert_eq!(dual.verified_at_unix, ai_ts, "返回与内存比较应使用独立 AI 探测时间");

    // 2. 兼容旧缓存（缺失 aiProbedAtUnix 时回退 verified_at_unix）
    let mut legacy_json = serde_json::to_value(&rec).unwrap();
    legacy_json.as_object_mut().unwrap().remove("aiProbedAtUnix");
    let legacy_rec: VerifiedNodeRecord = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy_rec.ai_probed_at_unix, 0);
    assert_eq!(legacy_rec.effective_ai_probed_at_unix(), deep_ts);

    // 3. 离线短 TTL：深测 5 小时前 + 刚探到离线（10s 前）-> 可见且为 offline
    let mut disk_map = HashMap::new();
    let mut stab_map = HashMap::new();
    disk_map.insert("US-Offline".into(), make_verified_record("ok", false, deep_ts, 3));
    let offline_ts = deep_ts + 5 * 3600;
    let (acc, _, snap) = merge_claude_probe_into_maps(
        &mut disk_map,
        Some(&mut stab_map),
        &ClaudeProbeMergeInput {
            node_name: "US-Offline",
            probe_ts: offline_ts,
            now_secs: offline_ts,
            claude_status: "offline",
            claude_label: "Claude 超时",
            cf_blocked: false,
            web_cf_challenge: false,
            blocked_country: false,
            delay_ms: None,
        },
    );
    assert!(acc);
    let offline_rec = snap.unwrap();
    assert_eq!(offline_rec.claude_status, "offline");
    assert_eq!(offline_rec.verified_at_unix, deep_ts);
    assert_eq!(offline_rec.ai_probed_at_unix, offline_ts);
    let stab_ts = Some(stab_map["US-Offline"].claude_verified_at_unix);
    assert!(
        is_verified_record_fresh(&offline_rec, offline_ts + 10, stab_ts),
        "深测 5h 前 + 刚探到离线 10s 内必须保持可见"
    );
    // 4. 离线探测已过 5 分钟（301s）-> 过期
    assert!(
        !is_verified_record_fresh(&offline_rec, offline_ts + 301, stab_ts),
        "离线探测超 5 分钟必须过期"
    );
    // 5. 深测超 72 小时，即使刚探过 Claude（10s 前）也必须过期
    let after_72h = deep_ts + 72 * 3600 + 10;
    let mut old_deep_fresh_ai = make_verified_record("ok", false, deep_ts, 3);
    old_deep_fresh_ai.ai_probed_at_unix = after_72h - 5;
    assert!(
        !is_verified_record_fresh(&old_deep_fresh_ai, after_72h, Some(after_72h - 5)),
        "深测超 72h 即使刚探过 Claude 也必须过期"
    );
    // 6. masked_ip 为空或 risk_level == unknown 仍按深测时间计 5 分钟短 TTL
    let mut unknown_risk = make_verified_record("ok", false, deep_ts, 3);
    unknown_risk.risk_level = "unknown".into();
    unknown_risk.ai_probed_at_unix = deep_ts + 600;
    assert!(!is_verified_record_fresh(&unknown_risk, deep_ts + 610, Some(deep_ts + 600)));
}

/// 返工 3（B8）：同节点换出口（含同 /16 内换 IP）同步更新哈希，旧限区不再命中；换回原 IP 仍命中；无完整 IP 脱敏变化清空旧哈希；毛刺拒绝不更新；磁盘不含明文 IP。
#[test]
fn b8_rework_exit_ip_change_updates_or_clears_hash_and_rejects_glitch() {
    let t0 = 1_800_000_000i64;
    let ip1 = "38.190.1.10";
    let ip2_same_16 = "38.190.2.20";
    let h1 = compute_exit_ip_hash(ip1).unwrap();
    let h2 = compute_exit_ip_hash(ip2_same_16).unwrap();
    assert_ne!(h1, h2);

    let mut store = AgyInferRestrictionStore::default();
    let mut stab = NodeStabilityRecord::default();

    // 1. 观测到 ip1，同步写入哈希与历史，并记录 400 限区
    apply_geo_observation_to_stability_entry(&mut stab, "US:38.190.xx.xx".into(), "38.190.xx.xx", Some(&h1), t0);
    assert_eq!(stab.last_exit_ip_hash, h1);
    record_infer_restriction_with_hash_in_store(&mut store, "US-01", "38.190.xx.xx", Some(&stab.last_exit_ip_hash), "400", t0);
    assert!(lookup_active_restriction_with_hash_in_store(&store, "US-01", "38.190.xx.xx", Some(&stab.last_exit_ip_hash), t0 + 10).is_some());

    // 2. 同节点在同 /16 内换成 ip2（preflight 传入同次观测的新哈希 h2）-> 旧限区不再命中！
    apply_geo_observation_to_stability_entry(&mut stab, "US:38.190.xx.xx".into(), "38.190.xx.xx", Some(&h2), t0 + 60);
    assert_eq!(stab.last_exit_ip_hash, h2);
    assert!(
        lookup_active_restriction_with_hash_in_store(&store, "US-01", "38.190.xx.xx", Some(&stab.last_exit_ip_hash), t0 + 70).is_none(),
        "同节点同 /16 内换 IP 后旧限区绝不得再命中"
    );

    // 3. 换回原 ip1 且未过期 -> 仍命中旧限区
    apply_geo_observation_to_stability_entry(&mut stab, "US:38.190.xx.xx".into(), "38.190.xx.xx", Some(&h1), t0 + 120);
    assert_eq!(stab.last_exit_ip_hash, h1);
    assert!(
        lookup_active_restriction_with_hash_in_store(&store, "US-01", "38.190.xx.xx", Some(&stab.last_exit_ip_hash), t0 + 130).is_some(),
        "换回原 IP 且未过期时应继续命中"
    );

    // 4. 拿不到完整 IP 但脱敏 IP 已变 -> 清空旧哈希，绝不沿用
    apply_geo_observation_to_stability_entry(&mut stab, "US:104.28.xx.xx".into(), "104.28.xx.xx", None, t0 + 180);
    assert!(stab.last_exit_ip_hash.is_empty(), "脱敏 IP 变化且无完整 IP 时必须清空旧哈希");

    // 5. 毛刺拒绝验证：is_cross_country_glitch 命中时 record_verified_node_geo_guarded_with_ip_hash 提前返回，绝不调用 apply_geo_observation 更新哈希
    let mut glitch_stab = NodeStabilityRecord::default();
    apply_geo_observation_to_stability_entry(&mut glitch_stab, "US:38.190.xx.xx".into(), "38.190.xx.xx", Some(&h1), t0);
    assert!(
        super::is_cross_country_glitch("🇺🇸美国-Test", "KR", &glitch_stab.landing_history),
        "已有本国历史后单次异国 KR 必须被判为毛刺并提前拒绝，不得更新 last_exit_ip_hash"
    );
    assert_eq!(glitch_stab.last_exit_ip_hash, h1);

    // 6. 持久化 JSON 均不含明文 IP
    let store_json = serde_json::to_string(&store).unwrap();
    let stab_json = serde_json::to_string(&stab).unwrap();
    for raw_ip in [ip1, ip2_same_16, "175.45.10.20"] {
        assert!(!store_json.contains(raw_ip), "store JSON 绝不得含明文 IP {raw_ip}");
        assert!(!stab_json.contains(raw_ip), "stability JSON 绝不得含明文 IP {raw_ip}");
    }
}

/// 收尾任务 1：preflight 451 记为 blocked、未归类 403 记为 unknown，均不推进离线轮次且 unknown 绝不洗白已有 blocked/cf_403。
#[test]
fn preflight_451_and_unclassified_403_record_status_and_never_whitewash() {
    let deep_ts = 1_800_000_000i64;
    // 1. 451 -> blocked，不推进离线轮次
    let (st_451, lbl_451, blk_451) =
        classify_preflight_claude_probe_status(false, false, false, false, "请求被拒 (HTTP 451)");
    assert_eq!((st_451, lbl_451, blk_451), ("blocked", "落地禁区", true));
    let mut disk = HashMap::new();
    let mut stab = HashMap::new();
    disk.insert("US-451".into(), make_verified_record("ok", false, deep_ts, 3));
    let (acc_451, _, snap_451) = merge_claude_probe_into_maps(
        &mut disk,
        Some(&mut stab),
        &ClaudeProbeMergeInput {
            node_name: "US-451",
            probe_ts: deep_ts + 60,
            now_secs: deep_ts + 60,
            claude_status: st_451,
            claude_label: lbl_451,
            cf_blocked: blk_451,
            web_cf_challenge: false,
            blocked_country: false,
            delay_ms: Some(90),
        },
    );
    assert!(acc_451);
    let rec_451 = snap_451.unwrap();
    assert_eq!(rec_451.claude_status, "blocked");
    assert!(rec_451.cf_blocked);
    assert_eq!(stab["US-451"].consecutive_offline_rounds, 0, "451 不得推进离线轮次");

    // 2. 未归类 403 -> unknown，不推进离线轮次；可更新旧 ok，但绝不洗白已有 blocked / cf_403
    let (st_403, lbl_403, blk_403) =
        classify_preflight_claude_probe_status(false, false, false, false, "请求被拒 (HTTP 403)");
    assert_eq!((st_403, lbl_403, blk_403), ("unknown", "Claude 待测", false));

    disk.insert("US-Ok".into(), make_verified_record("ok", false, deep_ts, 3));
    let (acc_ok, _, snap_ok) = merge_claude_probe_into_maps(
        &mut disk,
        Some(&mut stab),
        &ClaudeProbeMergeInput {
            node_name: "US-Ok",
            probe_ts: deep_ts + 60,
            now_secs: deep_ts + 60,
            claude_status: st_403,
            claude_label: lbl_403,
            cf_blocked: blk_403,
            web_cf_challenge: false,
            blocked_country: false,
            delay_ms: Some(90),
        },
    );
    assert!(acc_ok);
    assert_eq!(snap_ok.unwrap().claude_status, "unknown");
    assert_eq!(stab["US-Ok"].consecutive_offline_rounds, 0, "未归类 403 不得推进离线轮次");

    for (node, prev_st) in [("US-CF", "cf_403"), ("US-Blk", "blocked")] {
        disk.insert(node.into(), make_verified_record(prev_st, true, deep_ts, 3));
        let (acc_keep, _, _) = merge_claude_probe_into_maps(
            &mut disk,
            Some(&mut stab),
            &ClaudeProbeMergeInput {
                node_name: node,
                probe_ts: deep_ts + 60,
                now_secs: deep_ts + 60,
                claude_status: st_403,
                claude_label: lbl_403,
                cf_blocked: blk_403,
                web_cf_challenge: false,
                blocked_country: false,
                delay_ms: Some(90),
            },
        );
        assert!(!acc_keep, "未归类 403 unknown 绝不得洗白已有 {prev_st}");
        assert_eq!(disk[node].claude_status, prev_st);
        assert!(disk[node].cf_blocked);
    }
}
