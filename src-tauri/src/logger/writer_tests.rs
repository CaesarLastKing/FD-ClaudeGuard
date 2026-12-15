use super::*;
use crate::logger::read_recent_logs_in;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn async_logger_channel_batches_and_flushes_reliably() {
    let dir = tempdir().unwrap();
    for i in 0..10 {
        logger_sender()
            .try_send(LoggerCommand::WriteAsync(LogRecordPayload {
                dir: dir.path().to_path_buf(),
                level: "INFO".into(),
                module: "perf".into(),
                event: "async_batch".into(),
                duration_ms: Some(i),
                message: format!("async entry #{i}"),
                meta: None,
            }))
            .unwrap();
    }
    let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
    logger_sender()
        .send(LoggerCommand::Flush(
            Some(dir.path().to_path_buf()),
            ack_tx,
        ))
        .unwrap();
    ack_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("async logger writer thread must flush within 5s");
    flush_logger();
    let lines = read_recent_logs_in(dir.path(), 20);
    assert_eq!(lines.len(), 10);
    assert!(lines[0].contains("async entry #0"));
    assert!(lines[9].contains("async entry #9"));
}

#[test]
fn dedup_uses_monotonic_instant_preserves_cross_dir_summaries_and_flushes_on_explicit_flush() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let mut st = LogWriterState::new();
    let t0 = Instant::now();
    let wall_now = chrono::Local::now();
    // 1. 同目录 10s 内重复 WARN 被折叠计数，且墙钟大幅倒拨 1 小时后仍按单调 Instant 正确过期
    assert!(matches!(
        st.check_and_flush_dedup(
            dir_a.path(),
            DedupKeyRef {
                level: "WARN",
                module: "m",
                event: "evt_a",
                msg: "dup-msg",
            },
            wall_now,
            t0
        ),
        DedupDecision::Proceed {
            inserted_key: Some(_)
        }
    ));
    assert!(matches!(
        st.check_and_flush_dedup(
            dir_a.path(),
            DedupKeyRef {
                level: "WARN",
                module: "m",
                event: "evt_a",
                msg: "dup-msg",
            },
            wall_now - chrono::Duration::hours(1),
            t0 + Duration::from_secs(2)
        ),
        DedupDecision::Suppressed
    ));
    // 2. 跨目录过期写入绝不能删掉 dir_a 尚未落盘的 suppressed > 0 桶，也不得串写到 dir_b
    let t_expired = t0 + Duration::from_secs(DEDUP_WINDOW_SECS as u64 + 1);
    assert!(
        matches!(
            st.check_and_flush_dedup(
                dir_b.path(),
                DedupKeyRef {
                    level: "WARN",
                    module: "m",
                    event: "evt_b",
                    msg: "other-dir",
                },
                wall_now,
                t_expired
            ),
            DedupDecision::Proceed {
                inserted_key: Some(_)
            }
        ),
        "dir_b 首次写入应通过"
    );
    assert!(
        !st.pending_by_dir
            .contains_key(&dir_b.path().to_string_lossy().to_string()),
        "跨目录绝不能把 dir_a 汇总串入 dir_b 待写队列"
    );
    assert_eq!(st.dedup_map.len(), 2, "dir_a 有未刷汇总的过期桶必须保留");

    // 3. 显式 Flush 必须把 dir_a 挂起的 ×1 汇总落盘到 dir_a 日志文件
    st.flush_pending_dedup_summaries();
    st.flush_active().unwrap();
    let a_logs = read_recent_logs_in(dir_a.path(), 10);
    assert!(
        a_logs
            .iter()
            .any(|l| l.contains("[高频重复日志已合并 ×1] dup-msg")),
        "Flush 后 dir_a 应落盘挂起折叠汇总，实际: {a_logs:?}"
    );
}

#[test]
fn p2_02_evicting_64_saturated_dedup_buckets_preserves_all_summaries_zero_loss() {
    let root = tempdir().unwrap();
    let dirs: Vec<PathBuf> = (0..8).map(|i| root.path().join(format!("d_{i}"))).collect();
    let mut st = LogWriterState::new();
    let t0 = Instant::now();
    let wall_now = chrono::Local::now();

    for idx in 0..64usize {
        let d = &dirs[idx % dirs.len()];
        let msg = format!("warn-bucket-{idx:02}");
        assert!(matches!(
            st.check_and_flush_dedup(
                d,
                DedupKeyRef {
                    level: "WARN",
                    module: "sat",
                    event: "sat_evt",
                    msg: &msg,
                },
                wall_now,
                t0 + Duration::from_millis(idx as u64)
            ),
            DedupDecision::Proceed { .. }
        ));
    }
    assert_eq!(st.dedup_map.len(), 64);

    for idx in 0..64usize {
        let d = &dirs[idx % dirs.len()];
        let msg = format!("warn-bucket-{idx:02}");
        assert!(matches!(
            st.check_and_flush_dedup(
                d,
                DedupKeyRef {
                    level: "WARN",
                    module: "sat",
                    event: "sat_evt",
                    msg: &msg,
                },
                wall_now,
                t0 + Duration::from_millis(100 + idx as u64)
            ),
            DedupDecision::Suppressed
        ));
    }
    assert!(
        st.dedup_map.values().all(|b| b.suppressed == 1),
        "64 个活跃去重桶此时必须全部处于 suppressed == 1 待写态"
    );

    let dir_65 = root.path().join("d_extra");
    assert!(matches!(
        st.check_and_flush_dedup(
            &dir_65,
            DedupKeyRef {
                level: "WARN",
                module: "sat",
                event: "sat_evt",
                msg: "warn-bucket-64",
            },
            wall_now,
            t0 + Duration::from_millis(500)
        ),
        DedupDecision::Proceed { .. }
    ));
    assert!(matches!(
        st.check_and_flush_dedup(
            &dir_65,
            DedupKeyRef {
                level: "WARN",
                module: "sat",
                event: "sat_evt",
                msg: "warn-bucket-64",
            },
            wall_now,
            t0 + Duration::from_millis(510)
        ),
        DedupDecision::Suppressed
    ));
    assert_eq!(st.dedup_map.len(), 64);

    st.flush_pending_dedup_summaries();
    st.flush_active().unwrap();

    let mut all_lines = Vec::new();
    for d in dirs.iter().chain(std::iter::once(&dir_65)) {
        all_lines.extend(read_recent_logs_in(d, 50));
    }
    for idx in 0..=64usize {
        let needle = format!("[高频重复日志已合并 ×1] warn-bucket-{idx:02}");
        assert!(
            all_lines.iter().any(|l| l.contains(&needle)),
            "桶 #{idx} 的折叠汇总不得在 64 桶满淘汰时丢失，缺少: {needle}"
        );
    }
}

#[test]
fn p2_02_unwritable_dir_retains_pending_summaries_and_recovers_idempotently() {
    let root = tempdir().unwrap();
    let target_dir = root.path().join("transient_unwritable");

    let mut st = LogWriterState::new();
    let mk_rec = || LogRecordPayload {
        dir: target_dir.clone(),
        level: "ERROR".into(),
        module: "mihomo".into(),
        event: "pipe_timeout".into(),
        duration_ms: Some(300),
        message: "named pipe connect timeout".into(),
        meta: None,
    };

    // 1. 首条写入成功建桶，紧接 2 条相同 ERROR 进入去重折叠 (suppressed = 2)
    assert!(st.write_record(mk_rec()).is_ok());
    st.flush_active().unwrap();
    assert!(st.write_record(mk_rec()).is_ok());
    assert!(st.write_record(mk_rec()).is_ok());

    // 释放当前句柄后删除目录并用同名普通文件占据，模拟 Flush 时目标目录突发不可写
    st.active = None;
    fs::remove_dir_all(&target_dir).unwrap();
    File::create(&target_dir).unwrap();

    // 2. 目录被占用不可写时执行 Flush：汇总转入待写队列但因落盘失败必须保留在队列中不丢失
    st.flush_pending_dedup_summaries();
    let dir_key = target_dir.to_string_lossy().to_string();
    assert_eq!(
        st.pending_by_dir.get(&dir_key).map(|q| q.lines.len()),
        Some(1),
        "目录不可写导致 Flush 失败时，未落盘汇总必须保留在待写队列中"
    );
    assert!(
        st.pending_by_dir
            .get(&dir_key)
            .and_then(|q| q.last_error.as_ref())
            .is_some(),
        "必须记录最近一次写入失败原因"
    );

    // 3. 移除占用文件恢复目录可写，再次执行 Flush：应完整补写汇总并附带一条 log_writer_recovery 诊断记录
    fs::remove_file(&target_dir).unwrap();
    st.flush_pending_dedup_summaries();
    st.flush_active().unwrap();
    assert!(
        !st.pending_by_dir.contains_key(&dir_key),
        "恢复落盘并 flush 成功后应弹出队列并清空故障状态"
    );

    let logs_after_recover = read_recent_logs_in(&target_dir, 20);
    let summary_cnt = logs_after_recover
        .iter()
        .filter(|l| l.contains("[高频重复日志已合并 ×2] named pipe connect timeout"))
        .count();
    let recovery_cnt = logs_after_recover
        .iter()
        .filter(|l| l.contains("\"event\":\"log_writer_recovery\""))
        .count();
    assert_eq!(
        summary_cnt, 1,
        "恢复后应精确补写 1 条 ×2 汇总: {logs_after_recover:?}"
    );
    assert_eq!(
        recovery_cnt, 1,
        "恢复后应精确附带 1 条 log_writer_recovery 诊断记录: {logs_after_recover:?}"
    );

    // 4. 连续重复 Flush 绝不重复输出已弹出的汇总或恢复记录
    st.flush_pending_dedup_summaries();
    st.flush_pending_dedup_summaries();
    st.flush_active().unwrap();
    let logs_after_repeat = read_recent_logs_in(&target_dir, 20);
    assert_eq!(
        logs_after_repeat.len(),
        logs_after_recover.len(),
        "连续重复 Flush 严禁重复输出汇总或恢复记录"
    );
}

#[test]
fn p2_c_first_warn_write_failure_rolls_back_dedup_bucket_so_immediate_retry_keeps_full_event_meta() {
    let root = tempdir().unwrap();
    let blocked_dir = root.path().join("blocked_first_warn");
    File::create(&blocked_dir).unwrap();

    let mut st = LogWriterState::new();
    // 1. 首条 WARN 因目录不可写返回 Err：刚插入的 dedup 占位桶必须立即回滚，绝不残留假占位
    let first_res = st.write_record(LogRecordPayload {
        dir: blocked_dir.clone(),
        level: "WARN".into(),
        module: "killswitch".into(),
        event: "first_warn_event".into(),
        duration_ms: Some(12),
        message: "transient firewall rule retry".into(),
        meta: Some(json!({ "attempt": 1 })),
    });
    assert!(first_res.is_err());
    assert!(
        st.dedup_map.is_empty(),
        "首条 WARN 写盘失败后必须回滚 dedup_map 新占位桶，防恢复后 10s 内真实告警被静默抑制"
    );

    // 2. 目录立即恢复可写，10s 窗口内紧接投递相同 message 的 WARN：必须原样完整落盘并保留完整 event / meta！
    fs::remove_file(&blocked_dir).unwrap();
    st.write_record(LogRecordPayload {
        dir: blocked_dir.clone(),
        level: "WARN".into(),
        module: "killswitch".into(),
        event: "second_warn_event".into(),
        duration_ms: Some(18),
        message: "transient firewall rule retry".into(),
        meta: Some(json!({ "attempt": 2, "recovered": true })),
    })
    .expect("恢复可写后下一条相同 WARN 必须成功落盘");
    st.flush_active().unwrap();

    let lines = read_recent_logs_in(&blocked_dir, 20);
    assert!(
        lines.iter().any(|l| l.contains("\"event\":\"second_warn_event\"")
            && l.contains("\"attempt\":2")
            && l.contains("transient firewall rule retry")),
        "恢复后的首条相同 WARN 必须完整保留自身 event 与 meta 落盘，实际: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"event\":\"log_writer_recovery\"")),
        "此前写盘失败记录应在恢复时自动附带 log_writer_recovery 诊断条目，实际: {lines:?}"
    );
}

#[test]
fn fix01_evicted_unwritable_dirs_never_pollute_unrelated_healthy_dir_and_recover_on_same_dir() {
    let root = tempdir().unwrap();
    let mut st = LogWriterState::new();
    let mut blocked_dirs = Vec::new();

    // 1. 制造 18 个不可写目录（超过 MAX_PENDING_SUMMARY_DIRS = 16），触发目录桶淘汰溢出
    for idx in 0..18usize {
        let bad = root.path().join(format!("bad_dir_{idx:02}"));
        File::create(&bad).unwrap();
        let res = st.write_record(LogRecordPayload {
            dir: bad.clone(),
            level: "WARN".into(),
            module: "probe".into(),
            event: "io_fail".into(),
            duration_ms: None,
            message: format!("unwritable-{idx}"),
            meta: None,
        });
        assert!(res.is_err());
        blocked_dirs.push(bad);
    }
    assert!(
        !st.evicted_by_dir.is_empty(),
        "超过 16 个目录桶后应将淘汰桶状态按原目录隔离暂存"
    );

    // 2. 向全新健康目录写入 8 条重复 WARN + 1 条新 WARN：严禁混入任何跨目录 log_writer_recovery
    let healthy_dir = root.path().join("clean_healthy_dir");
    for _ in 0..8 {
        st.write_record(LogRecordPayload {
            dir: healthy_dir.clone(),
            level: "WARN".into(),
            module: "updater".into(),
            event: "log".into(),
            duration_ms: None,
            message: "经本机代理检查更新失败，自动回退直连重试".into(),
            meta: None,
        })
        .unwrap();
    }
    st.write_record(LogRecordPayload {
        dir: healthy_dir.clone(),
        level: "WARN".into(),
        module: "updater".into(),
        event: "log".into(),
        duration_ms: None,
        message: "直连检查恢复正常".into(),
        meta: None,
    })
    .unwrap();
    st.flush_active().unwrap();

    let healthy_lines = read_recent_logs_in(&healthy_dir, 20);
    assert_eq!(
        healthy_lines.len(),
        3,
        "无关健康目录绝不能被其他淘汰目录的 log_writer_recovery 污染: {healthy_lines:?}"
    );
    assert!(
        !healthy_lines
            .iter()
            .any(|l| l.contains("\"event\":\"log_writer_recovery\"")),
        "健康目录严禁出现 log_writer_recovery: {healthy_lines:?}"
    );
    assert!(healthy_lines[1].contains("[高频重复日志已合并 ×7]"));

    // 3. 被最早淘汰的 bad_dir_00 恢复可写并重开写入时，应在它自己的目录收到 log_writer_recovery
    let first_evicted = &blocked_dirs[0];
    fs::remove_file(first_evicted).unwrap();
    st.write_record(LogRecordPayload {
        dir: first_evicted.clone(),
        level: "INFO".into(),
        module: "probe".into(),
        event: "recovered_ok".into(),
        duration_ms: None,
        message: "first evicted dir writable again".into(),
        meta: None,
    })
    .unwrap();
    st.flush_active().unwrap();
    let recovered_lines = read_recent_logs_in(first_evicted, 20);
    assert!(
        recovered_lines
            .iter()
            .any(|l| l.contains("\"event\":\"log_writer_recovery\"")),
        "被淘汰目录自身恢复可写重开时应补写自身的 log_writer_recovery: {recovered_lines:?}"
    );
}

#[test]
fn dedup_distinguishes_distinct_events_with_same_message_and_preserves_orig_event_in_summary() {
    let dir = tempdir().unwrap();
    let mut st = LogWriterState::new();

    // 1. 10 秒内同 module 同 message 但不同 event 的两条 WARN 均必须正常落盘，不被错误折叠
    st.write_record(LogRecordPayload {
        dir: dir.path().to_path_buf(),
        level: "WARN".into(),
        module: "preflight".into(),
        event: "dns_probe_timeout".into(),
        duration_ms: Some(100),
        message: "probe timeout".into(),
        meta: None,
    })
    .unwrap();
    st.write_record(LogRecordPayload {
        dir: dir.path().to_path_buf(),
        level: "WARN".into(),
        module: "preflight".into(),
        event: "tcp_probe_timeout".into(),
        duration_ms: Some(120),
        message: "probe timeout".into(),
        meta: None,
    })
    .unwrap();

    // 2. 同 event 同 message 连续重复仍按原逻辑节流，并在汇总 meta 中保留 origEvent 等字段
    for _ in 0..2 {
        st.write_record(LogRecordPayload {
            dir: dir.path().to_path_buf(),
            level: "WARN".into(),
            module: "preflight".into(),
            event: "tcp_probe_timeout".into(),
            duration_ms: Some(130),
            message: "probe timeout".into(),
            meta: None,
        })
        .unwrap();
    }

    st.flush_pending_dedup_summaries();
    st.flush_active().unwrap();

    let lines = read_recent_logs_in(dir.path(), 10);
    assert_eq!(
        lines.len(),
        3,
        "两条不同 event 的 WARN 与 1 条同 event 汇总应全部落盘: {lines:?}"
    );
    let parsed: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(parsed[0]["event"], "dns_probe_timeout");
    assert_eq!(parsed[1]["event"], "tcp_probe_timeout");
    assert_eq!(parsed[2]["event"], "log_dedup_summary");
    assert_eq!(parsed[2]["meta"]["suppressed"], 2);
    assert_eq!(parsed[2]["meta"]["origLevel"], "WARN");
    assert_eq!(parsed[2]["meta"]["origEvent"], "tcp_probe_timeout");
    assert_eq!(parsed[2]["meta"]["origMessage"], "probe timeout");
}

#[test]
fn p1_1_logger_writer_end_to_end_sanitizes_nested_secrets_proxy_uri_and_space_path() {
    let dir = tempdir().unwrap();
    let mut st = LogWriterState::new();
    let safe_upper_url = format!("{}://example.com/Users/Public", "https");
    st.write_record(LogRecordPayload {
        dir: dir.path().to_path_buf(),
        level: "INFO".into(),
        module: "privacy".into(),
        event: "p1_1_contract".into(),
        duration_ms: Some(5),
        message: format!("share=vless://alice@198.51.100.12:1234?test=sample#office path=/Users/Demo Person (Work)/config list=/Users/Demo Person, next url=https://api.github.com/users/octocat upper={safe_upper_url}"),
        meta: Some(json!({
            "password": "plain-password-1",
            "cookie": "sid=plain-cookie-val",
            "privateKey": "plain-private-key-val",
            "tokens": ["demoA", "demoB"],
            "passwords": [123456],
            "tokenCode": "demoE",
            "secret": { "value": 123456, "nested": ["demoD"], "count": 2, "ok": true },
            "tokenCount": 42,
            "hasToken": true,
            "authCode": 200,
            "emptyToken": "",
            "share": "vless://alice@198.51.100.12:1234?test=sample#office",
            "spacePath": "/Users/Demo Person/config",
            "bareSpacePath": "/Users/Demo Person",
            "parenSpacePath": "/Users/Demo Person (Work)/config",
            "commaSpacePath": "/Users/Demo Person, next",
            "safeUrl": "https://api.github.com/users/octocat",
            "safeUpperUrl": &safe_upper_url
        })),
    })
    .unwrap();
    st.flush_active().unwrap();

    let lines = read_recent_logs_in(dir.path(), 5);
    assert_eq!(lines.len(), 1);
    let raw_line = &lines[0];
    for leak in [
        "plain-password-1",
        "plain-cookie-val",
        "plain-private-key-val",
        "demoA",
        "demoB",
        "demoD",
        "demoE",
        "123456",
        "alice",
        "198.51.100.12",
        "1234",
        "test=sample",
        "office",
        "Demo Person",
        "Person",
        "(Work)",
    ] {
        assert!(!raw_line.contains(leak), "logger 落盘链路泄露 {leak}: {raw_line}");
    }
    let parsed: Value = serde_json::from_str(raw_line).unwrap();
    let meta = &parsed["meta"];
    assert_eq!(meta["tokenCount"], 42);
    assert_eq!(meta["hasToken"], true);
    assert_eq!(meta["authCode"], 200);
    assert_eq!(meta["emptyToken"], "");
    assert_eq!(meta["tokenCode"], crate::protocol::REDACT_PLACEHOLDER);
    assert_eq!(meta["passwords"], json!([crate::protocol::REDACT_PLACEHOLDER]));
    assert_eq!(meta["secret"]["value"], crate::protocol::REDACT_PLACEHOLDER);
    assert_eq!(meta["secret"]["count"], 2);
    assert_eq!(meta["secret"]["ok"], true);
    assert_eq!(meta["safeUrl"], "https://api.github.com/users/octocat");
    assert_eq!(meta["safeUpperUrl"], safe_upper_url.as_str());
    assert_eq!(
        meta["spacePath"],
        format!("/Users/{}/config", crate::protocol::REDACT_PLACEHOLDER)
    );
    assert_eq!(
        meta["bareSpacePath"],
        format!("/Users/{}", crate::protocol::REDACT_PLACEHOLDER)
    );
    assert_eq!(
        meta["parenSpacePath"],
        format!("/Users/{}/config", crate::protocol::REDACT_PLACEHOLDER)
    );
    assert_eq!(
        meta["commaSpacePath"],
        format!("/Users/{}, next", crate::protocol::REDACT_PLACEHOLDER)
    );
    assert!(parsed["message"]
        .as_str()
        .unwrap()
        .contains("https://api.github.com/users/octocat"));
    assert!(parsed["message"]
        .as_str()
        .unwrap()
        .contains(&safe_upper_url));
    assert!(parsed["message"]
        .as_str()
        .unwrap()
        .contains(&format!("/Users/{}/config", crate::protocol::REDACT_PLACEHOLDER)));
    assert!(parsed["message"]
        .as_str()
        .unwrap()
        .contains(&format!("/Users/{}, next", crate::protocol::REDACT_PLACEHOLDER)));
}
