//! AGY 推理 400 被动哨兵单元测试（独立文件，严守 300 行拆分规范）。

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::agy_auth_verify::{apply_infer_restriction_to_agy_auth, AgyAuthRecord};
use super::agy_infer_guard::{
    advance_cursors_without_attribution_in_roots, can_attribute_infer_400,
    clear_infer_restriction_in_store, clear_node_only_infer_restriction_in_store,
    commit_seen_minute_buckets, extract_usable_snapshot_exit_ip, is_agy_infer_400_line,
    is_fresh_infer_400_hit, is_live_node_consistent_for_infer_attribution,
    is_symlink_or_reparse_point, lookup_active_restriction_in_store, parse_glog_line_timestamp,
    prime_cursors_to_eof, prune_expired_restrictions_in_store, record_infer_restriction_in_store,
    scan_agy_logs_in_roots, scan_agy_logs_staged_in_roots, should_fast_forward_on_live_recovery,
    AgyInferRestrictionStore, LogScanCursorState, AGY_INFER_RESTRICT_TTL_SECS,
    INFER_400_FRESH_WINDOW_SECS, MAX_SCANNED_LOGS,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_sessions_root() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fd-agy-infer-guard-test-{}-{}",
        std::process::id(),
        TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir); // swallow-ok: 测试清理旧临时目录
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

#[test]
fn parses_400_location_not_supported_dedups_same_minute_and_ignores_normal_lines() {
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-01").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-102500.log");
    let content = "\
I1221 10:26:23.100000 1234 server.go:88] loadCodeAssist ok\n\
E1221 10:26:24.123456 1234 client.go:210] streamGenerateContent error: FAILED_PRECONDITION (code 400): User location is not supported for the API use.\n\
E1221 10:26:49.999000 1234 client.go:210] streamGenerateContent error: FAILED_PRECONDITION (code 400): User location is not supported for the API use.\n\
E1221 10:27:05.000100 1234 client.go:210] status 400: LOCATION_NOT_ELIGIBLE\n\
E1221 10:27:10.000100 1234 client.go:210] HTTP 500 internal error unrelated\n";
    crate::config::atomic_write_text_safe(&log_file, content, "写入测试日志失败").unwrap();

    let mut state = LogScanCursorState::default();
    let now_unix = chrono::Utc::now().timestamp();
    let hits = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    // 10:26 同分钟两条去重为 1 条，10:27 再记 1 条，HTTP 500 不误报
    assert_eq!(hits.len(), 2);
    assert!(hits[0].reason.contains("FAILED_PRECONDITION (400)"));
    assert!(hits[1].reason.contains("LOCATION_NOT_ELIGIBLE"));
    assert_ne!(hits[0].seen_unix / 60, hits[1].seen_unix / 60);

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn incremental_scan_reads_only_appended_bytes_and_resets_on_truncation() {
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-02").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-110000.log");
    crate::config::atomic_write_text_safe(&log_file, "I1221 11:00:01.000000 1 ok\n", "写入测试日志失败").unwrap();

    let mut state = LogScanCursorState::default();
    let now_unix = chrono::Utc::now().timestamp();
    let h1 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(h1.is_empty());

    // 追加 1 条新 400
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(
            f,
            "E1221 11:05:12.000000 1 err: FAILED_PRECONDITION (code 400): User location is not supported for the API use."
        )
        .unwrap();
    }
    let h2 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(h2.len(), 1);

    // 未追加再次扫描应返回空（不重复扫旧内容）
    let h3 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(h3.is_empty());

    // 文件截断轮转（长度变小）后应重置 offset 并捕获新分钟 400
    crate::config::atomic_write_text_safe(
        &log_file,
        "E1221 11:09:00.000000 1 err: FAILED_PRECONDITION (code 400): User location is not supported\n",
        "写入截断测试日志失败",
    )
    .unwrap();
    let h4 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(h4.len(), 1);

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn attribution_guard_blocks_during_15s_switch_grace_or_direct_or_probe() {
    assert!(!can_attribute_infer_400("US-Node-01", true, false));
    assert!(!can_attribute_infer_400("US-Node-01", false, true));
    assert!(!can_attribute_infer_400("DIRECT", false, false));
    assert!(!can_attribute_infer_400("REJECT", false, false));
    assert!(!can_attribute_infer_400("", false, false));
    assert!(can_attribute_infer_400("US-Node-01", false, false));
}

#[test]
fn same_exit_ip_associates_expires_after_72h_and_invalidates_on_ip_change() {
    let mut store = AgyInferRestrictionStore::default();
    let t0 = 1_800_000_000i64;
    // B8：传入完整 IP 时按 SHA-256 哈希索引，落盘字段自动脱敏不落明文
    let rec = record_infer_restriction_in_store(
        &mut store,
        "US-ISP-01",
        "38.190.12.34",
        "FAILED_PRECONDITION (400)",
        t0,
    );
    assert_eq!(rec.exit_ip, "38.190.xx.xx");
    assert!(rec.exit_ip_hash.starts_with("sha256:"));
    assert!(!store.by_ip.contains_key("38.190.12.34"), "绝不得落明文 IP 作为索引键");

    // 同一完整 IP 的另一节点精准关联命中
    let hit_peer =
        lookup_active_restriction_in_store(&store, "US-ISP-02", "38.190.12.34", t0 + 3600);
    assert!(hit_peer.is_some());
    assert_eq!(hit_peer.unwrap().exit_ip, "38.190.xx.xx");

    // 同 /16 不同完整 IP 绝不得被连坐命中
    let same_slash16_other =
        lookup_active_restriction_in_store(&store, "US-ISP-03", "38.190.99.88", t0 + 3600);
    assert!(same_slash16_other.is_none(), "同 /16 不同完整 IP 不得连坐命中");

    // 超过 72h 自动过期
    let expired = lookup_active_restriction_in_store(
        &store,
        "US-ISP-01",
        "38.190.12.34",
        t0 + AGY_INFER_RESTRICT_TTL_SECS + 1,
    );
    assert!(expired.is_none());

    // 节点实测出口 IP 变更到新 IP 后自动失效（哪怕仍在同 /16）
    let ip_changed =
        lookup_active_restriction_in_store(&store, "US-ISP-01", "38.190.99.88", t0 + 120);
    assert!(ip_changed.is_none());

    // 显式清除
    assert!(clear_infer_restriction_in_store(
        &mut store,
        "US-ISP-01",
        "38.190.12.34"
    ));
    assert!(lookup_active_restriction_in_store(&store, "US-ISP-01", "38.190.12.34", t0 + 10).is_none());
}

#[test]
fn anti_whitewash_prevents_verified_ok_from_overriding_active_infer_restricted() {
    let mut store = AgyInferRestrictionStore::default();
    let t0 = 1_800_000_000i64;
    let infer_rec = record_infer_restriction_in_store(
        &mut store,
        "US-ISP-01",
        "38.190.xx.xx",
        "AGY 推理接口返回 FAILED_PRECONDITION (400)",
        t0,
    );
    let quota_ok = AgyAuthRecord {
        status: "verified_ok".into(),
        region: String::new(),
        detail: "已获取 AGY 配额快照（3 组）；Mihomo 确认经由 Claude-Fixed → US-ISP-01".into(),
        exit_chain: "Claude-Fixed → US-ISP-01".into(),
        verified_at_unix: t0 + 60,
        exit_ip: "38.190.xx.xx".into(),
        infer_verified: false,
    };
    let final_rec = apply_infer_restriction_to_agy_auth(quota_ok, Some(&infer_rec));
    assert_eq!(final_rec.status, "infer_restricted");
    assert_eq!(final_rec.verified_at_unix, t0, "必须刷新 verified_at_unix 为真实 400 命中时间");
    assert!(final_rec.detail.contains("配额可通"));
    assert!(final_rec.detail.contains("38.190.xx.xx"));
}

#[test]
fn cold_start_prime_skips_historical_400_and_freshness_filter_blocks_stale_hits() {
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-cold").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-090000.log");
    crate::config::atomic_write_text_safe(
        &log_file,
        "E1221 09:10:00.000000 1 err: FAILED_PRECONDITION (code 400): User location is not supported\n",
        "写入历史日志失败",
    )
    .unwrap();

    let mut state = LogScanCursorState::default();
    let now_unix = chrono::Utc::now().timestamp();
    prime_cursors_to_eof(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(state.initialized);
    // 冷启动预热后，历史旧 400 绝不触发归因
    let h1 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(h1.is_empty());

    // 追加新 400 才会被捕获
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(
            f,
            "E1221 12:30:00.000000 1 err: FAILED_PRECONDITION (code 400): User location is not supported"
        )
        .unwrap();
    }
    let h2 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(h2.len(), 1);

    // 新鲜度窗口边界：≤ 300s 放行，> 300s 历史旧报错拒绝归因
    assert!(is_fresh_infer_400_hit(now_unix - 10, now_unix));
    assert!(is_fresh_infer_400_hit(now_unix - INFER_400_FRESH_WINDOW_SECS, now_unix));
    assert!(!is_fresh_infer_400_hit(now_unix - INFER_400_FRESH_WINDOW_SECS - 1, now_unix));

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn real_device_location_not_eligible_matches_without_code_400_while_user_location_stays_strict() {
    // 真机 AICode 限区行不含 `code 400` 也必须命中
    assert!(is_agy_infer_400_line(
        "E1221 15:01:02.123456 999 aicode.go:42] AICode rejected request with LOCATION_NOT_ELIGIBLE"
    ));
    // `user location is not supported` 保持原精准条件（无 code 400 / FAILED_PRECONDITION 不误报）
    assert!(!is_agy_infer_400_line(
        "I1221 15:01:02.123456 999 docs.go:10] hint: user location is not supported in some regions"
    ));
    assert!(is_agy_infer_400_line(
        "E1221 15:01:02.123456 999 client.go:10] FAILED_PRECONDITION: User location is not supported"
    ));
}

#[test]
fn parse_glog_timestamp_handles_new_year_rollover() {
    use chrono::{Datelike, Local, NaiveDate, TimeZone};
    // 12/31 启动的日志在次年 01/01 00:05:10 写入（文件名年份仍为 2026，now_unix 在 2027-01-01 00:05:30）
    let now_dt = Local
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(2027, 1, 1)
                .unwrap()
                .and_hms_opt(0, 5, 30)
                .unwrap(),
        )
        .earliest()
        .unwrap();
    let ts = parse_glog_line_timestamp(
        "E0101 00:05:10.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE",
        2026,
        now_dt.timestamp(),
    )
    .expect("跨年正例应成功解析时间戳");
    let parsed_local = Local.timestamp_opt(ts, 0).single().unwrap();
    assert_eq!(parsed_local.year(), 2027, "跨年日志应自动补偿为 2027 年");
    assert_eq!(now_dt.timestamp() - ts, 20);
    assert!(is_fresh_infer_400_hit(ts, now_dt.timestamp()));
}

#[test]
fn streaming_half_line_waits_for_newline_and_256k_skip_drops_leading_fragment() {
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-stream").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-130000.log");

    // 1. 先只写入半行（无 '\n'）→ 游标停留在 0，不提前消费导致后半行漏检
    crate::config::atomic_write_text_safe(
        &log_file,
        "E1221 13:01:00.000000 1 aicode.go:1] AICode rejected ",
        "写入半行测试日志失败",
    )
    .unwrap();
    let mut state = LogScanCursorState::default();
    let now_unix = chrono::Utc::now().timestamp();
    let h1 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(h1.is_empty());
    assert_eq!(state.cursors.get(&log_file).map(|(off, _)| *off), Some(0));

    // 2. 补齐后半行 + '\n'，同时后面再跟一条未写完的半行 → 命中第一条，游标仅推进到首个 '\n' 之后
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        write!(
            f,
            "request with LOCATION_NOT_ELIGIBLE\nE1221 13:02:00.000000 1 aicode.go:1] AICode "
        )
        .unwrap();
    }
    let h2 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(h2.len(), 1);

    // 3. 补齐第二条半行 + '\n' → 准确命中第二条
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "rejected request with LOCATION_NOT_ELIGIBLE").unwrap();
    }
    let h3 = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(h3.len(), 1);

    // 4. 超过 256KB 跳读时跳过首个 '\n' 前的残片，仅解析残片之后的完整行
    let big_file = log_dir.join("acp-server-20261221-140000.log");
    let frag = "FRAGMENT_PREFIX LOCATION_NOT_ELIGIBLE\n";
    let real = "E1221 14:05:00.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE\n";
    let pad_line = "I1221 14:04:00.000000 1 normal padding line for 256k window\n";
    // 让 frag 末尾 24 字节（完整包含 "LOCATION_NOT_ELIGIBLE\n"）落在 256KB 窗口开头成为残片
    let target_after_frag = 256 * 1024 - 24;
    let mut after_frag = String::with_capacity(target_after_frag + 64);
    while after_frag.len() + real.len() + pad_line.len() <= target_after_frag {
        after_frag.push_str(pad_line);
    }
    let rem = target_after_frag.saturating_sub(after_frag.len() + real.len());
    if rem > 1 {
        after_frag.push_str(&"N".repeat(rem - 1));
        after_frag.push('\n');
    }
    after_frag.push_str(real);
    let mut full_text = String::with_capacity(20 * 1024 + frag.len() + after_frag.len());
    full_text.push_str(&"X".repeat(20 * 1024));
    full_text.push_str(frag);
    full_text.push_str(&after_frag);
    assert!(full_text.len() > 256 * 1024);
    crate::config::atomic_write_text_safe(&big_file, &full_text, "写入 256KB 跳读测试日志失败")
        .unwrap();

    let mut big_state = LogScanCursorState::default();
    let h_big = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut big_state, now_unix);
    // big_file 中残片被跳过，仅命中 real（1 条）
    let big_hits: Vec<_> = h_big
        .iter()
        .filter(|h| h.source_file == "acp-server-20261221-140000.log")
        .collect();
    assert_eq!(big_hits.len(), 1, "256KB 跳读应跳过首残片且命中后续完整行");

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn capacity_48_per_file_bucket_dedup_pruning_and_snapshot_ip_fallback() {
    assert_eq!(MAX_SCANNED_LOGS, 48);
    // 快照脱敏 IP 过滤占位文本并保留有效 IP
    assert_eq!(extract_usable_snapshot_exit_ip("待探测出口 IP"), None);
    assert_eq!(extract_usable_snapshot_exit_ip(""), None);
    assert_eq!(
        extract_usable_snapshot_exit_ip(" 38.190.xx.xx "),
        Some("38.190.xx.xx".to_string())
    );

    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-multi").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let f1 = log_dir.join("acp-server-20261221-150000.log");
    let f2 = log_dir.join("acp-server-20261221-150001.log");
    let line = "E1221 15:10:00.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE\n";
    crate::config::atomic_write_text_safe(&f1, line, "写入多文件去重测试日志1失败").unwrap();
    crate::config::atomic_write_text_safe(&f2, line, "写入多文件去重测试日志2失败").unwrap();

    let mut state = LogScanCursorState::default();
    let now_unix = chrono::Utc::now().timestamp();
    // 预填 140 个旧游标与过期去重桶，验证扫描后自动裁剪到 ≤ 128 并淘汰旧桶
    for i in 0..140u64 {
        let p = PathBuf::from(format!("old-{i}.log"));
        state.cursors.insert(p.clone(), (10, 10));
        state.cursor_last_seen_unix.insert(p.clone(), now_unix - 10_000 + i as i64);
        state.seen_minute_buckets.insert((p, (now_unix / 60) - 30));
    }
    let hits = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    // 两个不同文件同分钟按 (PathBuf, minute) 独立去重，均应命中
    assert_eq!(hits.len(), 2);
    assert!(state.cursors.len() <= 128, "超 128 个旧游标必须裁剪");
    let min_bucket = (now_unix / 60) - 10;
    assert!(
        state.seen_minute_buckets.iter().all(|(_, b)| *b >= min_bucket),
        "早于 now_unix/60 - 10 的旧去重桶必须淘汰"
    );

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn grace_window_or_audit_skip_advances_cursor_and_never_frames_new_node() {
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-grace").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-160000.log");
    crate::config::atomic_write_text_safe(&log_file, "I1221 16:00:00.000000 1 start\n", "写入初始日志失败")
        .unwrap();

    let mut state = LogScanCursorState::default();
    let now_unix = chrono::Utc::now().timestamp();
    prime_cursors_to_eof(std::slice::from_ref(&root), &mut state, now_unix);

    // 模拟旧节点或深度核验期间写入 400
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(
            f,
            "E1221 16:00:05.000000 1 err: FAILED_PRECONDITION (code 400): User location is not supported"
        )
        .unwrap();
    }
    // 宽限期 / 核验期跳过归因时必须快进游标至 EOF，彻底消费旧 400
    advance_cursors_without_attribution_in_roots(std::slice::from_ref(&root), &mut state, now_unix + 10);

    // 宽限期结束后切到纯净新节点再扫描，绝不可延迟捞出宽限期前的旧 400 嫁祸新节点
    let hits_after_grace = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix + 25);
    assert!(hits_after_grace.is_empty(), "宽限期内的旧 400 不得延迟嫁祸给新节点");

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn live_node_consistency_guard_fails_closed_on_mismatch_or_missing_live_selection() {
    assert!(is_live_node_consistent_for_infer_attribution("US-Node-01", Some("US-Node-01")));
    assert!(is_live_node_consistent_for_infer_attribution(" US-Node-01 ", Some("US-Node-01 ")));
    // 慢切点或外部切点导致 snapshot 滞后时必须拒绝归因
    assert!(!is_live_node_consistent_for_infer_attribution("US-Node-Old", Some("JP-Node-New")));
    // Mihomo 实时锁点探测失败必须 Fail-Closed 拒绝归因
    assert!(!is_live_node_consistent_for_infer_attribution("US-Node-01", None));
    assert!(!is_live_node_consistent_for_infer_attribution("US-Node-01", Some("  ")));
    assert!(!is_live_node_consistent_for_infer_attribution("", Some("US-Node-01")));
}

#[test]
fn parse_glog_timestamp_handles_leap_day_rollover_and_local_naive_iso() {
    use chrono::{Datelike, Local, NaiveDate, TimeZone};
    // 非闰年 2027 启动的日志跨至闰年 2028-02-29 写入
    let leap_now = Local
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(2028, 2, 29)
                .unwrap()
                .and_hms_opt(12, 0, 30)
                .unwrap(),
        )
        .earliest()
        .unwrap();
    let leap_ts = parse_glog_line_timestamp(
        "E0229 12:00:10.000000 1 aicode.go:1] LOCATION_NOT_ELIGIBLE",
        2027,
        leap_now.timestamp(),
    )
    .expect("闰年跨年日志应成功解析");
    let parsed_leap = Local.timestamp_opt(leap_ts, 0).single().unwrap();
    assert_eq!((parsed_leap.year(), parsed_leap.month(), parsed_leap.day()), (2028, 2, 29));

    // 无时区 ISO 时间按本地时区解析（与当前本地时刻对齐，消除 8h 偏差）
    let local_iso_now = Local
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(2026, 12, 21)
                .unwrap()
                .and_hms_opt(10, 26, 50)
                .unwrap(),
        )
        .earliest()
        .unwrap();
    let iso_ts = parse_glog_line_timestamp(
        "2026-12-21T10:26:24 FAILED_PRECONDITION (code 400): User location is not supported",
        2026,
        local_iso_now.timestamp(),
    )
    .expect("无时区 ISO 行应成功解析");
    assert_eq!(local_iso_now.timestamp() - iso_ts, 26);
}

#[test]
fn parse_glog_timestamp_blocks_same_year_stale_rollover_handles_iso_frac_and_rejects_timeless_lines() {
    use chrono::{Datelike, Local, NaiveDate, TimeZone};
    // 1. 2026-01-01 旧日志在 2026-12-31 23:59:30 绝不可误加 1 年变成 2027-01-01 未来新鲜 400
    let year_end_now = Local
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(2026, 12, 31)
                .unwrap()
                .and_hms_opt(23, 59, 30)
                .unwrap(),
        )
        .earliest()
        .unwrap();
    let stale_ts = parse_glog_line_timestamp(
        "E0101 00:00:10.000000 1 aicode.go:1] LOCATION_NOT_ELIGIBLE",
        2026,
        year_end_now.timestamp(),
    )
    .expect("同年旧日志应解析为 2026 年原始时间");
    let stale_local = Local.timestamp_opt(stale_ts, 0).single().unwrap();
    assert_eq!(stale_local.year(), 2026, "同年旧日志绝不可跨年误补成 2027");
    assert!(
        !is_fresh_infer_400_hit(stale_ts, year_end_now.timestamp()),
        "2026-01-01 旧日志在 2026-12-31 必须被 5 分钟新鲜度门禁拦截"
    );

    // 2. 带小数秒与首尾 [] / , 包裹的无时区 ISO 行应正确解析
    let iso_now = Local
        .from_local_datetime(
            &NaiveDate::from_ymd_opt(2026, 12, 21)
                .unwrap()
                .and_hms_opt(10, 26, 50)
                .unwrap(),
        )
        .earliest()
        .unwrap();
    let iso_frac_ts = parse_glog_line_timestamp(
        "[2026-12-21T10:26:24.456], FAILED_PRECONDITION (code 400): User location is not supported",
        2026,
        iso_now.timestamp(),
    )
    .expect("带毫秒与方括号包裹的无时区 ISO 应成功解析");
    assert_eq!(iso_now.timestamp() - iso_frac_ts, 26);

    // 3. 无时间戳续行/残行返回 None，且增量扫描直接跳过不触发归因
    assert_eq!(
        parse_glog_line_timestamp(
            "  caused by: FAILED_PRECONDITION (code 400): User location is not supported",
            2026,
            iso_now.timestamp(),
        ),
        None
    );
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-notime").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-170000.log");
    crate::config::atomic_write_text_safe(
        &log_file,
        "  continuation line: FAILED_PRECONDITION (code 400): User location is not supported\n",
        "写入无时间戳残行测试日志失败",
    )
    .unwrap();
    let mut state = LogScanCursorState::default();
    let hits = scan_agy_logs_in_roots(
        std::slice::from_ref(&root),
        &mut state,
        chrono::Utc::now().timestamp(),
    );
    assert!(hits.is_empty(), "无时间戳残行不得按 now_unix 放行触发归因");
    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn clear_infer_restriction_removes_sibling_nodes_sharing_same_exit_ip() {
    let mut store = AgyInferRestrictionStore::default();
    let t0 = 1_800_000_000i64;
    let r1 = record_infer_restriction_in_store(&mut store, "US-ISP-01", "38.190.1.10", "400", t0);
    record_infer_restriction_in_store(&mut store, "US-ISP-02", "38.190.1.10", "400", t0 + 10);
    record_infer_restriction_in_store(&mut store, "JP-ISP-01", "45.10.2.20", "400", t0 + 20);
    record_infer_restriction_in_store(&mut store, "SG-NoIp-01", "", "400", t0 + 30);

    // 显式传 IP 清除时，同完整 IP 哈希兄弟节点 US-ISP-02 在 by_node 中也必须同步清除，不影响其他 IP 或空 IP 节点
    assert!(clear_infer_restriction_in_store(&mut store, "US-ISP-01", "38.190.1.10"));
    assert!(!store.by_ip.contains_key(&r1.exit_ip_hash));
    assert!(!store.by_node.contains_key("US-ISP-01"));
    assert!(!store.by_node.contains_key("US-ISP-02"), "同 IP 兄弟节点不得残留在 by_node");
    assert!(store.by_node.contains_key("JP-ISP-01"));
    assert!(store.by_node.contains_key("SG-NoIp-01"));

    // 仅传 node_name（空 exit_ip）时，通过旧记录反查 exit_ip_hash 并同步清除同 IP 兄弟节点
    let r3 = record_infer_restriction_in_store(&mut store, "US-ISP-03", "38.191.5.6", "400", t0 + 40);
    record_infer_restriction_in_store(&mut store, "US-ISP-04", "38.191.5.6", "400", t0 + 50);
    assert!(clear_infer_restriction_in_store(&mut store, "US-ISP-03", ""));
    assert!(!store.by_ip.contains_key(&r3.exit_ip_hash));
    assert!(!store.by_node.contains_key("US-ISP-04"), "通过 node 反查 IP 哈希清除时也必须清理同 IP 兄弟节点");
}

#[test]
fn prune_expired_restrictions_removes_entries_older_than_ttl_and_keeps_active() {
    let mut store = AgyInferRestrictionStore::default();
    let now = 1_800_500_000i64;
    let expired_ts = now - AGY_INFER_RESTRICT_TTL_SECS - 1;
    let active_ts = now - AGY_INFER_RESTRICT_TTL_SECS + 60;
    let old_rec = record_infer_restriction_in_store(&mut store, "Old-Node", "1.1.1.1", "400", expired_ts);
    let fresh_rec = record_infer_restriction_in_store(&mut store, "Fresh-Node", "2.2.2.2", "400", active_ts);

    let pruned = prune_expired_restrictions_in_store(&mut store, now);
    assert_eq!(pruned, 2, "过期节点的 by_node 与 by_ip 两条记录均应被裁剪");
    assert!(!store.by_node.contains_key("Old-Node"));
    assert!(!store.by_ip.contains_key(&old_rec.exit_ip_hash));
    assert!(store.by_node.contains_key("Fresh-Node"));
    assert!(store.by_ip.contains_key(&fresh_rec.exit_ip_hash));
}

#[test]
fn parse_glog_timestamp_rejects_malformed_utf8_prefix_without_panic() {
    let now_unix = 1_800_000_000i64;
    // 索引 13 处落入多字节 UTF-8 字符（2 字节 é / 3 字节 U+FFFD），不得触发切片 panic 毒死 Mutex
    for malformed in [
        "E1221 10:26:2é 1234 client.go:1] LOCATION_NOT_ELIGIBLE",
        "E1221 10:26:2\u{FFFD} 1234 client.go:1] LOCATION_NOT_ELIGIBLE",
        "E1221 1é:26:24 1234 client.go:1] LOCATION_NOT_ELIGIBLE",
        "E1221 10:2é:24 1234 client.go:1] LOCATION_NOT_ELIGIBLE",
    ] {
        assert_eq!(
            parse_glog_line_timestamp(malformed, 2026, now_unix),
            None,
            "畸形 UTF-8 行首 {malformed:?} 应安全返回 None 且不 panic"
        );
    }
}

#[test]
fn record_infer_restriction_keeps_latest_timestamp_and_freshness_uses_saturating_sub() {
    let mut store = AgyInferRestrictionStore::default();
    let t_new = 1_800_000_200i64;
    let t_old = 1_800_000_120i64;
    let first = record_infer_restriction_in_store(&mut store, "US-ISP-01", "38.190.1.10", "newer-reason", t_new);
    let merged = record_infer_restriction_in_store(
        &mut store,
        "US-ISP-01",
        "38.190.1.10",
        "older-reason",
        t_old,
    );
    assert_eq!(merged.last_seen_unix, t_new, "同轮旧文件不得倒序覆盖更新时间戳");
    assert_eq!(merged.reason, "newer-reason", "同轮旧文件不得倒序覆盖更新原因");
    assert_eq!(merged.hit_count, 2);
    assert_eq!(store.by_ip[&first.exit_ip_hash].last_seen_unix, t_new);
    assert_eq!(store.by_node["US-ISP-01"].reason, "newer-reason");

    // 更新时间戳不早于旧记录时正常覆写
    let updated = record_infer_restriction_in_store(
        &mut store,
        "US-ISP-01",
        "38.190.1.10",
        "latest-reason",
        t_new + 30,
    );
    assert_eq!(updated.last_seen_unix, t_new + 30);
    assert_eq!(updated.reason, "latest-reason");
    assert_eq!(updated.hit_count, 3);

    // 极端时间戳下 saturating_sub 不溢出 panic
    assert!(!is_fresh_infer_400_hit(i64::MIN, i64::MAX));
    assert!(!is_fresh_infer_400_hit(i64::MAX, i64::MIN));
}

#[test]
fn clear_node_only_preserves_same_ip_siblings_and_unknown_ip_appends_hint() {
    let mut store = AgyInferRestrictionStore::default();
    let t0 = 1_800_000_000i64;
    let r1 = record_infer_restriction_in_store(&mut store, "US-ISP-01", "38.190.1.10", "400 限区", t0);
    record_infer_restriction_in_store(&mut store, "US-ISP-02", "38.190.1.10", "400 限区", t0 + 10);

    // 仅清目标节点 by_node 时，绝不反查 old.exit_ip_hash 删除 by_ip 或同 IP 兄弟节点 US-ISP-02
    assert!(clear_node_only_infer_restriction_in_store(&mut store, "US-ISP-01"));
    assert!(!store.by_node.contains_key("US-ISP-01"));
    assert!(store.by_ip.contains_key(&r1.exit_ip_hash), "by_ip 索引必须保留");
    assert!(store.by_node.contains_key("US-ISP-02"), "同 IP 兄弟节点不得被误清");
    assert!(!clear_node_only_infer_restriction_in_store(&mut store, "US-ISP-01"));
    assert!(!clear_node_only_infer_restriction_in_store(&mut store, "  "));

    // 未知出口 IP 记录在 reason 末尾自动追加明确提示且不重复拼接
    let rec_no_ip = record_infer_restriction_in_store(&mut store, "SG-NoIp-01", "", "AGY 推理 400", t0 + 20);
    assert!(rec_no_ip.reason.contains("出口 IP 未知，换 IP 后需手动清除"));
    let looked_up = lookup_active_restriction_in_store(&store, "SG-NoIp-01", "", t0 + 30).unwrap();
    assert_eq!(
        looked_up.reason.matches("出口 IP 未知").count(),
        1,
        "未知出口 IP 提示不得重复拼接: {}",
        looked_up.reason
    );
}

#[test]
fn rt_p1_1_rejects_info_warn_and_conversation_echo_poisoning_while_preserving_real_errors() {
    let now_unix = chrono::Utc::now().timestamp();

    // 1. glog I（INFO）与 W（WARN）级行绝不得触发被动 400 封禁，也不得通过时间戳解析
    let info_echo = "I1221 10:26:24.123456 1234 chat.go:88] user asked: FAILED_PRECONDITION (code 400): User location is not supported";
    let info_lne = "I1221 10:26:25.123456 1234 chat.go:90] AICode rejected request with LOCATION_NOT_ELIGIBLE";
    let warn_lne = "W1221 10:26:26.123456 1234 ui.go:12] status 400: LOCATION_NOT_ELIGIBLE";
    let iso_info = "2026-12-21T10:26:27 INFO FAILED_PRECONDITION (code 400): User location is not supported";
    for rejected in [info_echo, info_lne, warn_lne, iso_info] {
        assert!(!is_agy_infer_400_line(rejected), "非错误级日志绝不可误判为 400: {rejected}");
        assert_eq!(parse_glog_line_timestamp(rejected, 2026, now_unix), None, "非错误级日志绝不可通过时间戳解析: {rejected}");
    }

    // 2. 即使写入 E 级日志，明显对话回显载荷或无服务端错误上下文的裸关键词也绝不可反杀误封
    let e_chat_echo = r#"E1221 10:26:28.123456 1234 chat.go:99] {"role":"user","content":"FAILED_PRECONDITION (code 400): User location is not supported"}"#;
    let e_tool_echo = "E1221 10:26:29.123456 1234 runner.go:11] tool_output: AICode rejected request with LOCATION_NOT_ELIGIBLE";
    let e_bare_mention = "E1221 10:26:30.123456 1234 docs.go:11] troubleshooting note mentions LOCATION_NOT_ELIGIBLE in faq";
    for rejected in [e_chat_echo, e_tool_echo, e_bare_mention] {
        assert!(!is_agy_infer_400_line(rejected), "对话回显/裸提及绝不可误封健康节点: {rejected}");
    }

    // 3. 真实 E/F 级 acp-server 错误正常命中
    let real_e = "E1221 10:26:31.123456 1234 aicode.go:42] AICode rejected request with LOCATION_NOT_ELIGIBLE";
    let real_f = "F1221 10:26:32.123456 1234 client.go:210] FAILED_PRECONDITION (code 400): User location is not supported";
    assert!(is_agy_infer_400_line(real_e));
    assert!(is_agy_infer_400_line(real_f));
    assert!(parse_glog_line_timestamp(real_e, 2026, now_unix).is_some());
    assert!(parse_glog_line_timestamp(real_f, 2026, now_unix).is_some());

    // 4. 端到端扫描测试：日志中仅含 INFO 回显反杀行时，命中数为 0
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-poison").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join("acp-server-20261221-180000.log");
    let poison_content = format!("{info_echo}\n{info_lne}\n{e_chat_echo}\n{e_bare_mention}\n");
    crate::config::atomic_write_text_safe(&log_file, &poison_content, "写入反杀测试日志失败").unwrap();
    let mut state = LogScanCursorState::default();
    let hits = scan_agy_logs_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(hits.is_empty(), "INFO/回显反杀行绝不可产出任何被动 400 命中: {hits:?}");
    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn p2_7_live_recovery_fast_forward_policy_and_symlink_rejection() {
    // 1. 只要发生过断联（had_live_unavailable == true），恢复首轮无论节点是否同名都必须无条件快进游标，
    //    彻底堵死 NodeA → 断联外部切 B 触发 400 → 切回 NodeA 错嫁漏洞
    assert!(!should_fast_forward_on_live_recovery(false, Some("US-01"), "JP-01"));
    assert!(should_fast_forward_on_live_recovery(true, Some("US-01"), "US-01"));
    assert!(should_fast_forward_on_live_recovery(true, Some("US-01"), "JP-01"));
    assert!(should_fast_forward_on_live_recovery(true, None, "US-01"));
    assert!(should_fast_forward_on_live_recovery(true, Some("US-01"), "  "));

    // 2. 普通文件不被误判为符号链接；若当前环境允许创建符号链接则验证扫描直接拒绝
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-sym").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let outside_target = root.join("outside-secret.txt");
    crate::config::atomic_write_text_safe(
        &outside_target,
        "E1221 19:00:00.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE\n",
        "写入外部目标文件失败",
    )
    .unwrap();
    assert!(!is_symlink_or_reparse_point(&fs::symlink_metadata(&outside_target).unwrap()));

    let link_path = log_dir.join("acp-server-20261221-190000.log");
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&outside_target, &link_path);
    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&outside_target, &link_path);
    if link_res.is_ok() {
        assert!(is_symlink_or_reparse_point(&fs::symlink_metadata(&link_path).unwrap()));
        let mut state = LogScanCursorState::default();
        let hits = scan_agy_logs_in_roots(
            std::slice::from_ref(&root),
            &mut state,
            chrono::Utc::now().timestamp(),
        );
        assert!(hits.is_empty(), "符号链接伪造日志必须被 symlink_metadata 拒绝");
    }

    // 3. 扫描根目录本身为符号链接时也必须在入口处直接拒绝
    let real_sessions = make_temp_sessions_root();
    let real_log_dir = real_sessions.join("sess-real").join("log");
    fs::create_dir_all(&real_log_dir).unwrap();
    crate::config::atomic_write_text_safe(
        &real_log_dir.join("acp-server-20261221-191000.log"),
        "E1221 19:10:00.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE\n",
        "写入真实目录日志失败",
    )
    .unwrap();
    let root_link = root.join("linked-root");
    #[cfg(windows)]
    let dir_link_res = std::os::windows::fs::symlink_dir(&real_sessions, &root_link);
    #[cfg(unix)]
    let dir_link_res = std::os::unix::fs::symlink(&real_sessions, &root_link);
    if dir_link_res.is_ok() {
        let mut state = LogScanCursorState::default();
        let hits = scan_agy_logs_in_roots(
            std::slice::from_ref(&root_link),
            &mut state,
            chrono::Utc::now().timestamp(),
        );
        assert!(hits.is_empty(), "符号链接根目录必须在入口处直接拒绝");
    }
    let _ = fs::remove_dir_all(&real_sessions); // swallow-ok: 测试临时目录清理
    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}

#[test]
fn r2_p1_4_iso_log_level_variants_rejected_and_staged_bucket_not_consumed_on_discard() {
    let now_unix = chrono::Utc::now().timestamp();
    // 1. 位移/括号包裹的非错误级 ISO 日志变体全部拒绝
    for rejected in [
        "2026-12-21T10:26:24 [pid=1] [tid=2] [INFO] FAILED_PRECONDITION (code 400): User location is not supported",
        "2026-12-21T10:26:24 (INFO) AICode rejected request with LOCATION_NOT_ELIGIBLE",
        "2026-12-21T10:26:24 <WARN> FAILED_PRECONDITION (code 400): User location is not supported",
        "2026-12-21T10:26:24 [worker-1] LEVEL=TRACE status 400: LOCATION_NOT_ELIGIBLE",
        "2026-12-21 10:26:24 [pid=1] [tid=2] LEVEL=WARNING FAILED_PRECONDITION (code 400): User location is not supported",
        "2026-12-21T10:26:24 [level=\"INFO\"] AICode rejected request with LOCATION_NOT_ELIGIBLE",
    ] {
        assert!(!is_agy_infer_400_line(rejected), "位移/括号包裹非错误级日志绝不可误判 400: {rejected}");
        assert_eq!(parse_glog_line_timestamp(rejected, 2026, now_unix), None, "非错误级日志不得通过时间戳解析: {rejected}");
    }

    // 2. 无明确错误级且无结构化错误上下文的 ISO 行被拒绝；带明确 ERROR 或结构化 400 上下文的正常放行
    assert!(!is_agy_infer_400_line("2026-12-21T10:26:24 [tag] LOCATION_NOT_ELIGIBLE"));
    assert!(is_agy_infer_400_line("2026-12-21T10:26:24 [pid=1] [ERROR] LOCATION_NOT_ELIGIBLE"));
    assert!(is_agy_infer_400_line("2026-12-21T10:26:24 [ERROR] trace info: FAILED_PRECONDITION (code 400): User location is not supported"));
    assert!(is_agy_infer_400_line("2026-12-21T10:26:24 FAILED_PRECONDITION (code 400): User location is not supported"));

    // 3. 二次复核失败丢弃 hits 时不提前消费 seen_minute_buckets，同分钟紧随真实 400 不被吞掉
    // 注意：使用基于 now_unix 的当前本地分钟构造 glog 时间戳，避免超过 BUCKET_RETENTION_MINUTES（10 分钟）后被自动淘汰
    let now_local = chrono::TimeZone::timestamp_opt(&chrono::Local, now_unix, 0)
        .single()
        .expect("valid local timestamp");
    let file_stamp = now_local.format("%Y%m%d-%H%M00").to_string();
    let glog_minute = now_local.format("E%m%d %H:%M").to_string();
    let root = make_temp_sessions_root();
    let log_dir = root.join("sess-staged").join("log");
    fs::create_dir_all(&log_dir).unwrap();
    let log_file = log_dir.join(format!("acp-server-{file_stamp}.log"));
    crate::config::atomic_write_text_safe(
        &log_file,
        &format!("{glog_minute}:10.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE\n"),
        "写入第一条 400 日志失败",
    )
    .unwrap();
    let mut state = LogScanCursorState::default();
    let staged1 = scan_agy_logs_staged_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(staged1.len(), 1);
    assert!(state.seen_minute_buckets.is_empty(), "暂存扫描不得提前消费去重桶");

    // 模拟二次复核失败丢弃 staged1（不调用 commit_seen_minute_buckets），同分钟紧随写入真实 400
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "{glog_minute}:42.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE").unwrap();
    }
    let staged2 = scan_agy_logs_staged_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert_eq!(staged2.len(), 1, "上次丢弃未提交去重桶，同分钟紧随真实 400 必须命中");

    // 模拟确认落盘后提交去重桶，再追加同分钟第 3 条应正确去重
    let buckets: Vec<_> = staged2.iter().map(|(_, b)| b.clone()).collect();
    commit_seen_minute_buckets(&mut state, &buckets, now_unix);
    {
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "{glog_minute}:55.000000 1 aicode.go:1] AICode rejected request with LOCATION_NOT_ELIGIBLE").unwrap();
    }
    let staged3 = scan_agy_logs_staged_in_roots(std::slice::from_ref(&root), &mut state, now_unix);
    assert!(staged3.is_empty(), "已提交去重桶后，同分钟后续重复 400 应被去重");

    let _ = fs::remove_dir_all(&root); // swallow-ok: 测试临时目录清理
}
