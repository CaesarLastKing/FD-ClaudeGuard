use super::*;
use crate::config::AppConfig;
use crate::state::{build_initial_snapshot, PreflightItem};
use chrono::TimeZone;

#[test]
fn diag01_trail_filters_60s_prioritizes_warn_error_redacts_secrets_and_caps_10() {
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 10, 0, 30).single().unwrap();
    let mut lines = Vec::new();

    // 1. 超过 60s 窗口的旧记录（09:59:10Z，距今 80s）必须被丢弃
    lines.push(
        json!({
            "ts": "2026-12-13T09:59:10.000Z",
            "level": "ERROR",
            "module": "mihomo",
            "event": "old_timeout",
            "message": "too old record"
        })
        .to_string(),
    );

    // 2. 60s 内塞入 9 条普通 INFO + 4 条高优先级 WARN/ERROR（共 13 条，应优先保留全部 4 条 WARN/ERROR + 最新 6 条 INFO = 10 条）
    for i in 0..9 {
        lines.push(
            json!({
                "ts": format!("2026-12-13T10:00:{:02}.000Z", i),
                "level": "INFO",
                "module": "preflight",
                "event": "step_ok",
                "durationMs": 10 + i,
                "message": format!("info step #{i}")
            })
            .to_string(),
        );
    }
    lines.push(
        json!({
            "ts": "2026-12-13T10:00:15.500Z",
            "level": "WARN",
            "module": "dns_probe",
            "event": "dns_failed",
            "durationMs": 1200,
            "meta": { "reason": "timeout", "secretField": "should-not-appear" },
            "message": "node MyPrivateVPS-US-01 user alice@example.com sk-ant-api03-1234567890abcdef path C:\\Users\\xujun\\secret"
        })
        .to_string(),
    );
    for j in 0..3 {
        lines.push(
            json!({
                "ts": format!("2026-12-13T10:00:2{j}.000Z"),
                "level": "ERROR",
                "module": "mihomo",
                "event": "pipe_fail",
                "meta": { "reason": "io_error" },
                "message": format!("pipe error #{j} {}", "X".repeat(180))
            })
            .to_string(),
        );
    }

    let trail =
        collect_recent_diag_trail_from_lines(&lines, now, "MyPrivateVPS-US-01", "US");
    assert_eq!(trail.len(), 10, "最多保留 10 条窗口内记录");
    let serialized = serde_json::to_string(&trail).unwrap();
    assert!(!serialized.contains("too old record"), "超 60s 旧日志不得入选");
    assert!(!serialized.contains("MyPrivateVPS-US-01"), "私有节点名必须掩码");
    assert!(serialized.contains("[NODE:US#"), "应替换为匿名节点哈希标签");
    assert!(!serialized.contains("alice@example.com"), "邮箱必须脱敏");
    assert!(!serialized.contains("sk-ant-"), "密钥必须脱敏");
    assert!(!serialized.contains("xujun"), "本机用户名路径必须脱敏");
    assert!(!serialized.contains("should-not-appear"), "非白名单 meta 子字段严禁外泄");

    // 校验 4 条高危记录全部保留且单条 msg <= 120 字符
    let hi_cnt = trail
        .iter()
        .filter(|e| matches!(e["level"].as_str(), Some("WARN" | "ERROR")))
        .count();
    assert_eq!(hi_cnt, 4);
    for item in &trail {
        let msg_chars = item["msg"].as_str().unwrap().chars().count();
        assert!(msg_chars <= 120, "msg 字符数必须 <= 120, 实得 {msg_chars}");
    }
}

#[test]
fn diag01_enforces_hard_3072_byte_budget_by_trimming_oldest_trail_items() {
    let mut snap = build_initial_snapshot(&AppConfig::default());
    snap.clash_online = true;
    snap.clash_port = 7897;
    snap.clash_version = "Mihomo Meta v1.19.3".into();
    snap.region_code = "US".into();
    snap.must_passed = 11;
    snap.must_total = 12;

    let runtime_snap = build_compact_runtime_snap_with_elevated(&snap, true);
    let mut big_trail = Vec::new();
    for i in 0..10 {
        big_trail.push(json!({
            "ts": format!("10:00:0{i}.000Z"),
            "level": "ERROR",
            "module": "preflight_dns_probe",
            "event": format!("domain_resolve_timeout_{i}"),
            "reason": "timeout_exceeded",
            "durationMs": 1500,
            "msg": format!("entry-{i}: {}", "A".repeat(120)),
        }));
    }
    let mut tev = json!({
        "category": "tool_diag",
        "event_type": "fix_item_failed",
        "level": "error",
        "tag": "node_dns",
        "signature": "S".repeat(200),
        "repeat_count": 1,
        "pre_ban_factors": [],
        "env": {
            "failedSummary": "B".repeat(200),
            "failedEvidence": "C".repeat(320),
        },
        "client_event_id": "fix:node_dns:202612131000",
    });

    attach_diag_context_and_enforce_budget(&mut tev, big_trail, runtime_snap);
    let encoded = serde_json::to_string(&tev).unwrap();
    assert!(
        encoded.len() <= MAX_TELEMETRY_EVENT_JSON_BYTES,
        "序列化体积必须严格 <= 3072 字节，实际 {} 字节",
        encoded.len()
    );
    let kept_trail = tev["env"]["diagTrail"].as_array().unwrap();
    assert!(!kept_trail.is_empty(), "裁剪后仍应保留离故障最近的尾部记录");
    assert!(
        kept_trail
            .last()
            .unwrap()["msg"]
            .as_str()
            .unwrap()
            .starts_with("entry-9:"),
        "必须优先裁剪最旧记录、保留最新记录 entry-9"
    );
    assert_eq!(tev["env"]["runtimeSnap"]["elevated"], true);
}

#[test]
fn diag01_persistent_must_fail_requires_streak_ge_2_and_skips_when_clash_offline() {
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 10, 5, 0).single().unwrap();
    let mut streaks = HashMap::new();
    let mk_item = |id: &str, status: CheckStatus| PreflightItem {
        id: id.into(),
        part: CheckPart::Must,
        cat: "proxy".into(),
        icon: "dns".into(),
        mode: "auto".into(),
        title: id.into(),
        status,
        summary: "DNS fake-ip not matched".into(),
        evidence: "claude.ai -> 1.2.3.4".into(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };

    let mut snap = build_initial_snapshot(&AppConfig::default());
    snap.clash_online = true;
    let rep_fail = PreflightReport {
        checked_at: "2026-12-13T10:05:00Z".into(),
        stage: "preflight".into(),
        items: vec![
            mk_item("node_proxy", CheckStatus::Ok),
            mk_item("node_dns", CheckStatus::Fail),
        ],
    };

    // 第 1 次失败：不触发
    assert!(
        evaluate_persistent_must_fail_with_streaks(&mut streaks, &rep_fail, &snap, now).is_none()
    );
    // 第 2 次连续失败：触发 preflight_must_persistent_fail 且包含逐项状态码
    let ev = evaluate_persistent_must_fail_with_streaks(&mut streaks, &rep_fail, &snap, now)
        .expect("连续第 2 次失败应产出诊断事件");
    assert_eq!(ev["event_type"], "preflight_must_persistent_fail");
    assert_eq!(ev["tag"], "node_dns");
    assert_eq!(ev["env"]["itemStatuses"]["node_proxy"], "ok");
    assert_eq!(ev["env"]["itemStatuses"]["node_dns"], "fail");

    // Clash 离线时清零计数且不触发
    snap.clash_online = false;
    assert!(
        evaluate_persistent_must_fail_with_streaks(&mut streaks, &rep_fail, &snap, now).is_none()
    );
    assert!(streaks.is_empty());
}


#[test]
fn p1_4_masks_both_current_and_locked_private_nodes_and_enforces_hard_3072b_fallback() {
    let now: DateTime<Utc> = "2026-12-13T10:05:00Z".parse().unwrap();
    let lines = vec![
        serde_json::json!({
            "ts": "2026-12-13T10:04:50Z",
            "level": "WARN",
            "module": "node_lock",
            "event": "restore_failed",
            "meta": { "reason": "target MyLockedVPS-Tokyo-02 unreachable from DriftedVPS-HK-99" },
            "message": "锁定节点「MyLockedVPS-Tokyo-02」不可达，当前漂移在「DriftedVPS-HK-99」"
        })
        .to_string(),
    ];
    let trail = collect_recent_diag_trail_from_lines_with_locked(
        &lines,
        now,
        "DriftedVPS-HK-99",
        Some("MyLockedVPS-Tokyo-02"),
        "JP",
    );
    assert_eq!(trail.len(), 1);
    let dumped = serde_json::to_string(&trail).unwrap();
    assert!(!dumped.contains("DriftedVPS-HK-99"), "当前节点名必须掩码: {dumped}");
    assert!(!dumped.contains("MyLockedVPS-Tokyo-02"), "锁定节点名必须同时掩码: {dumped}");

    // 即使 env 中塞入超大自定义扩展字段，硬兜底也必须确保整条事件 <= 3072 字节
    let mut huge_ev = serde_json::json!({
        "category": "tool_diag",
        "event_type": "fix_item_failed",
        "level": "warn",
        "tag": "node_dns",
        "signature": "x".repeat(400),
        "env": {
            "dnsProbe": "d".repeat(2500),
            "itemStatuses": { "huge": "s".repeat(1500) },
        },
        "client_event_id": "fix_fail:node_dns:1",
    });
    attach_diag_context_and_enforce_budget(&mut huge_ev, trail, serde_json::json!({"clashOnline": true}));
    let final_bytes = serde_json::to_string(&huge_ev).unwrap().len();
    assert!(
        final_bytes <= MAX_TELEMETRY_EVENT_JSON_BYTES,
        "超大扩展字段下整条事件仍须 <= 3072B，实际 {final_bytes}B"
    );
}

#[test]
fn node_geo_transient_jitter_under_120s_does_not_trigger_persistent_fail_but_cf403_does() {
    let mut states: HashMap<String, PersistentFailState> = HashMap::new();
    let mut snap = build_initial_snapshot(&AppConfig::default());
    snap.clash_online = true;
    snap.current_node = "UnitedStates 02".into();
    snap.region_code = "US".into();
    let mk_item = |id: &str, status: CheckStatus, summary: &str| PreflightItem {
        id: id.into(),
        part: CheckPart::Must,
        cat: "proxy".into(),
        icon: "geo".into(),
        mode: "auto".into(),
        title: id.into(),
        status,
        summary: summary.into(),
        evidence: summary.into(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };
    let mk_geo_fail = |summary: &str| PreflightReport {
        checked_at: "2026-12-14T09:00:00Z".into(),
        stage: "preflight".into(),
        items: vec![
            mk_item("node_proxy", CheckStatus::Ok, "ok"),
            mk_item("node_geo", CheckStatus::Fail, summary),
        ],
    };

    let t0: DateTime<Utc> = "2026-12-14T09:00:00Z".parse().unwrap();
    let t_18s: DateTime<Utc> = "2026-12-14T09:00:18Z".parse().unwrap();
    let t_125s: DateTime<Utc> = "2026-12-14T09:02:05Z".parse().unwrap();
    let jitter_rep = mk_geo_fail("探测 Anthropic API 达总预算截止 (7502ms/7500ms)");

    // 第 1 次瞬态超时：不触发
    assert!(evaluate_persistent_must_fail_with_state(&mut states, &jitter_rep, &snap, t0).is_none());
    // 18 秒后第 2 次瞬态超时（未满 120s 持续窗口）：仍不触发，防 18s 抖动误报云端
    assert!(evaluate_persistent_must_fail_with_state(&mut states, &jitter_rep, &snap, t_18s).is_none());
    // 持续超过 120 秒后再次失败：认定为持续故障，触发上报
    let ev = evaluate_persistent_must_fail_with_state(&mut states, &jitter_rep, &snap, t_125s)
        .expect("持续超过 120s 的 node_geo 失败应触发上报");
    assert_eq!(ev["tag"], "node_geo");

    // 明确命中 CF 403 拉黑：即使间隔 18 秒，连续 2 次立即上报
    states.clear();
    let cf_rep = mk_geo_fail("CF 403 已拉黑 (HTTP 403, server=cloudflare)");
    assert!(evaluate_persistent_must_fail_with_state(&mut states, &cf_rep, &snap, t0).is_none());
    let ev_cf = evaluate_persistent_must_fail_with_state(&mut states, &cf_rep, &snap, t_18s)
        .expect("CF 403 拉黑应连续 2 次立即上报");
    assert_eq!(ev_cf["tag"], "node_geo");
}

#[test]
fn node_geo_negated_cf403_wording_does_not_bypass_120s_window() {
    let mut states: HashMap<String, PersistentFailState> = HashMap::new();
    let mut snap = build_initial_snapshot(&AppConfig::default());
    snap.clash_online = true;
    snap.current_node = "UnitedStates 02".into();
    snap.region_code = "US".into();
    let mk_item = |id: &str, status: CheckStatus, summary: &str, evidence: &str| PreflightItem {
        id: id.into(),
        part: CheckPart::Must,
        cat: "proxy".into(),
        icon: "geo".into(),
        mode: "auto".into(),
        title: id.into(),
        status,
        summary: summary.into(),
        evidence: evidence.into(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };
    let rep = PreflightReport {
        checked_at: "2026-12-14T09:00:00Z".into(),
        stage: "preflight".into(),
        items: vec![
            mk_item("node_proxy", CheckStatus::Ok, "ok", "ok"),
            mk_item(
                "node_geo",
                CheckStatus::Fail,
                "出口地理探针瞬态超时",
                "可达 (TLS 正常 · 无认证响应 HTTP 404 · 非 CF 403)",
            ),
        ],
    };

    let t0: DateTime<Utc> = "2026-12-14T09:00:00Z".parse().unwrap();
    let t_18s: DateTime<Utc> = "2026-12-14T09:00:18Z".parse().unwrap();
    let t_125s: DateTime<Utc> = "2026-12-14T09:02:05Z".parse().unwrap();

    assert!(evaluate_persistent_must_fail_with_state(&mut states, &rep, &snap, t0).is_none());
    assert!(
        evaluate_persistent_must_fail_with_state(&mut states, &rep, &snap, t_18s).is_none(),
        "否定语境「非 CF 403」绝不可误判为 CF 403 拉黑从而绕过 120s 窗口"
    );
    let ev = evaluate_persistent_must_fail_with_state(&mut states, &rep, &snap, t_125s)
        .expect("满 120s 窗口后应正常上报持续失败");
    assert_eq!(ev["tag"], "node_geo");
}

#[test]
fn node_geo_clock_rollback_reanchors_first_failed_without_false_trigger_or_stall() {
    let mut states: HashMap<String, PersistentFailState> = HashMap::new();
    let mut snap = build_initial_snapshot(&AppConfig::default());
    snap.clash_online = true;
    snap.current_node = "UnitedStates 02".into();
    snap.region_code = "US".into();
    let mk_item = |id: &str, status: CheckStatus, summary: &str| PreflightItem {
        id: id.into(),
        part: CheckPart::Must,
        cat: "proxy".into(),
        icon: "geo".into(),
        mode: "auto".into(),
        title: id.into(),
        status,
        summary: summary.into(),
        evidence: summary.into(),
        guide: String::new(),
        fix_label: None,
        is_kill_item: false,
        is_failover: false,
    };
    let rep = PreflightReport {
        checked_at: "2026-12-14T09:05:00Z".into(),
        stage: "preflight".into(),
        items: vec![
            mk_item("node_proxy", CheckStatus::Ok, "ok"),
            mk_item("node_geo", CheckStatus::Fail, "探测 Anthropic API 超时"),
        ],
    };

    let t0: DateTime<Utc> = "2026-12-14T09:05:00Z".parse().unwrap();
    let t_rolled_back: DateTime<Utc> = "2026-12-14T09:00:00Z".parse().unwrap();
    let t_after_reanchor_125s: DateTime<Utc> = "2026-12-14T09:02:05Z".parse().unwrap();

    // 第 1 次失败记录 t0
    assert!(evaluate_persistent_must_fail_with_state(&mut states, &rep, &snap, t0).is_none());
    // 时钟回拨 5 分钟：必须重锚 first_failed_unix 为回拨后时间且不误触发
    assert!(
        evaluate_persistent_must_fail_with_state(&mut states, &rep, &snap, t_rolled_back).is_none(),
        "时钟回拨瞬间 span=0，不得误触发"
    );
    assert_eq!(states["node_geo"].first_failed_unix, t_rolled_back.timestamp());
    // 从重锚时刻起满 125s（此时仍早于原 t0）：不再被未来时间戳永久卡死，正常触发上报
    let ev = evaluate_persistent_must_fail_with_state(&mut states, &rep, &snap, t_after_reanchor_125s)
        .expect("重锚后持续满 120s 应正常触发，不得因原未来时间戳永久延长");
    assert_eq!(ev["tag"], "node_geo");
}

#[test]
fn diag0529_trail_masks_old_current_and_locked_nodes_from_log_meta() {
    let now: DateTime<Utc> = "2026-12-24T10:05:00Z".parse().unwrap();
    let line = |ts: &str, message: &str, meta: Value| {
        serde_json::json!({
            "ts": ts, "level": "WARN", "module": "agy_infer",
            "event": "infer_400_scan_skipped", "message": message, "meta": meta,
        })
        .to_string()
    };
    let lines = vec![
        // 时间窗外的日志仍须贡献节点名
        line("2026-12-24T09:00:00Z", "早期记录", serde_json::json!({ "prevLiveNode": "vmess-cf" })),
        line(
            "2026-12-24T10:04:50Z",
            "快照 vmess-cf 与实时 vmess-cf-premium 不一致，锁定 Locked-SG-09，曾用 Relay-HK-7，泛名 XY",
            serde_json::json!({
                "reason": "node Old-DE-Frankfurt mismatch",
                "snapshotNode": "vmess-cf", "liveNode": "vmess-cf-premium",
                "node": "Relay-HK-7", "prevNode": "Old-DE-Frankfurt", "curNode": "  ", "newNode": "XY",
            }),
        ),
    ];
    let trail = collect_recent_diag_trail_from_lines_with_locked(
        &lines,
        now,
        "vmess-cf-premium",
        Some("Locked-SG-09"),
        "JP",
    );
    assert_eq!(trail.len(), 1);
    let dumped = serde_json::to_string(&trail).unwrap();
    for raw in ["vmess-cf", "premium", "Locked-SG-09", "Relay-HK-7", "Old-DE"] {
        assert!(!dumped.contains(raw), "节点原名泄露 {raw}: {dumped}");
    }
    assert_eq!(dumped.matches("[NODE:JP#").count(), 1, "仅当前节点可标当前地区: {dumped}");
    assert!(dumped.contains("[NODE:XX#"), "旧节点地区未知: {dumped}");
    assert!(dumped.contains("泛名 XY"), "过短 ASCII 名沿用跳过规则，避免污染正文: {dumped}");
}

#[test]
fn diag0529_budget_keeps_failed_summary_until_last() {
    let mut ev = serde_json::json!({
        "category": "tool_diag",
        "env": {
            "failedSummary": "s".repeat(200),
            "zzUnknownBulk": "z".repeat(4000),
        },
    });
    attach_diag_context_and_enforce_budget(&mut ev, Vec::new(), Value::Null);
    assert!(serde_json::to_string(&ev).unwrap().len() <= MAX_TELEMETRY_EVENT_JSON_BYTES);
    assert!(ev["env"]["failedSummary"].is_string(), "超大扩展字段应先于 failedSummary 被剥离: {ev}");
}


#[test]
fn diag0529_body_only_node_slots_never_export_private_suffixes() {
    let now: DateTime<Utc> = "2026-12-24T10:05:00Z".parse().unwrap();
    let lines: Vec<_> = [
        "节点「Private A」B」探测失败",
        "Claude-Fixed 被外部改为「Private A」，已自动切回锁定节点「Private B」",
        "双平台补测完成但 Claude-Fixed 已切换离「Private C」",
        "节点实测落盘 (1/2): node=Private D cc=US",
        "开始逐个节点深度实测: total=4 original_node=Private E",
        "AGY 实测完成：node=Current status=ok chain=Private F",
        "reason=live_node_mismatch snapshot=Private G live=Current",
        "stage=recovered, detail=node=Private H, loc=US",
        "IPC timeout",
    ].iter().map(|msg| json!({
        "ts": "2026-12-24T10:04:59Z", "level": "WARN", "module": "mihomo",
        "event": "probe", "message": msg, "meta": {"reason":"node=Private I"}
    }).to_string()).collect();
    let trail = collect_recent_diag_trail_from_lines_with_locked(
        &lines, now, "Current", Some("Locked"), "US",
    );
    assert_eq!(trail.len(), lines.len());
    let dump = serde_json::to_string(&trail).unwrap();
    assert!(!dump.contains("Private"), "{dump}");
    assert!(dump.contains("IPC timeout"));
    assert!(dump.contains("stage=recovered"));
}

#[test]
fn diag0529_trims_prev_and_chinese_switch_markers_with_live_word_boundary() {
    let now: DateTime<Utc> = "2026-12-25T10:05:00Z".parse().unwrap();
    let lines: Vec<_> = [
        "Mihomo 断联恢复：prev=SecretOld live=Current",
        "探测期间策略组节点已由「SecretFrom」切换为「SecretTo」",
        "已从「SecretPrev」切换至最优合规备选节点「SecretNext」",
        "status=ok,live=SecretEdge",
        "keep alive=true without truncation",
    ].iter().map(|msg| json!({
        "ts": "2026-12-25T10:04:59Z", "level": "WARN", "module": "mihomo",
        "event": "probe", "message": msg
    }).to_string()).collect();
    let trail = collect_recent_diag_trail_from_lines_with_locked(
        &lines, now, "Current", Some("Locked"), "US",
    );
    let dump = serde_json::to_string(&trail).unwrap();
    for secret in ["SecretOld", "SecretFrom", "SecretTo", "SecretPrev", "SecretNext", "SecretEdge"] {
        assert!(!dump.contains(secret), "节点原名泄露 {secret}: {dump}");
    }
    assert!(dump.contains("keep alive=true without truncation"));
}
