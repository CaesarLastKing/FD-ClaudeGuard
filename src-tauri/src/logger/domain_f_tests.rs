use super::writer::{try_send_async_on, LogRecordPayload, LogWriterState};
use super::*;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};
use tempfile::tempdir;

fn write_fixture(path: &Path, content: &[u8]) {
    let mut f = File::create(path).unwrap();
    f.write_all(content).unwrap();
}

#[test]
fn f4_read_recent_logs_continues_from_rotated_archives_in_chronological_order_with_byte_cap() {
    let dir = tempdir().unwrap();
    let date = chrono::Local::now().format("%Y%m%d").to_string();
    let stem = format!("guard-runtime-{date}");

    // 构造当天 2 个历史轮转归档（按时间先后）+ 1 个刚轮转后只有 2 行的活动文件
    let archive_older = dir.path().join(format!("{stem}-080000-000.jsonl"));
    let archive_newer = dir.path().join(format!("{stem}-090000-000.jsonl"));
    let archive_seq10 = dir.path().join(format!("{stem}-090000-000-10.jsonl"));
    let active_file = dir.path().join(format!("{stem}.jsonl"));

    write_fixture(
        &archive_older,
        b"{\"seq\":1,\"msg\":\"a1\"}\n{\"seq\":2,\"msg\":\"a2\"}\n{\"seq\":3,\"msg\":\"a3\"}\n",
    );
    write_fixture(
        &archive_newer,
        b"{\"seq\":4,\"msg\":\"b1\"}\n{\"seq\":5,\"msg\":\"b2\"}\n",
    );
    write_fixture(&archive_seq10, b"{\"seq\":6,\"msg\":\"b3\"}\n");
    write_fixture(
        &active_file,
        b"{\"seq\":7,\"msg\":\"c1\"}\n{\"seq\":8,\"msg\":\"c2\"}\n",
    );

    // 1. 请求最近 6 行：活动文件仅 2 行，必须按时间倒序续读归档，最终返回时间正序 seq 3..=8
    let lines = read_recent_logs_in(dir.path(), 6);
    assert_eq!(lines.len(), 6, "应跨归档补足 6 行，实际: {lines:?}");
    let seqs: Vec<i64> = lines
        .iter()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(
        seqs,
        vec![3, 4, 5, 6, 7, 8],
        "必须按严格时间顺序拼接历史归档与活动文件"
    );

    // 2. 总字节上限护栏：当总预算仅够读活动文件 + 部分最近归档时，不得无界继续读取更老归档
    let capped = read_recent_logs_in_with_budget(dir.path(), 100, 60);
    assert!(
        capped.len() <= 3 && capped.last().unwrap().contains("\"seq\":8"),
        "超过总字节上限后必须停止续读更旧归档，实际: {capped:?}"
    );
}

#[test]
fn f5_async_queue_full_counts_drops_non_blocking_and_writes_recovery_summary() {
    let dir = tempdir().unwrap();
    let dropped = AtomicU64::new(0);
    let (tx, rx) = mpsc::sync_channel(1);

    let mk = |msg: &str| LogRecordPayload {
        dir: dir.path().to_path_buf(),
        level: "INFO".into(),
        module: "test".into(),
        event: "evt".into(),
        duration_ms: None,
        message: msg.into(),
        meta: None,
    };

    // 1. 容量为 1 的通道先塞满，再投递 3 条必须立即返回 false（不阻塞）并原子累加丢弃计数
    assert!(try_send_async_on(&tx, &dropped, mk("queued-1")));
    assert!(!try_send_async_on(&tx, &dropped, mk("dropped-1")));
    assert!(!try_send_async_on(&tx, &dropped, mk("dropped-2")));
    assert!(!try_send_async_on(&tx, &dropped, mk("dropped-3")));
    assert_eq!(dropped.load(Ordering::Relaxed), 3);

    // 释放通道积压，模拟写线程恢复消费并落盘后续日志
    drop(rx);
    let mut state = LogWriterState::new();
    let now_dt = chrono::Local::now();
    state
        .write_record_with_clock_and_dropped(mk("recovered-entry"), now_dt, &dropped)
        .unwrap();
    state.flush_active().unwrap();

    assert_eq!(
        dropped.load(Ordering::Relaxed),
        0,
        "汇总补写成功后丢弃计数应原子归零"
    );

    let lines = read_recent_logs_in(dir.path(), 10);
    let summary_lines: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("\"event\":\"log_queue_dropped_summary\""))
        .collect();
    assert_eq!(
        summary_lines.len(),
        1,
        "恢复后必须补写 1 条队列丢弃汇总日志，实际: {lines:?}"
    );
    let summary_json: Value = serde_json::from_str(summary_lines[0]).unwrap();
    assert_eq!(summary_json["meta"]["droppedCount"], 3);
    assert!(
        lines.iter().any(|l| l.contains("recovered-entry")),
        "恢复后的正常日志也应一并落盘"
    );
}

#[test]
fn f6_cross_day_rotation_triggers_old_log_cleanup_automatically() {
    let dir = tempdir().unwrap();
    let dropped = AtomicU64::new(0);
    let mut state = LogWriterState::new();

    // 预置 1 份 40 天前过期日志与 1 份 5 天前未过期日志
    let expired_log = dir.path().join("guard-runtime-20200101.jsonl");
    let recent_log = dir.path().join("guard-runtime-20261217.jsonl");
    write_fixture(&expired_log, b"{\"msg\":\"expired\"}\n");
    write_fixture(&recent_log, b"{\"msg\":\"recent\"}\n");
    let now_sys = SystemTime::now();
    fs::OpenOptions::new()
        .write(true)
        .open(&expired_log)
        .unwrap()
        .set_modified(now_sys - Duration::from_secs(40 * 86_400))
        .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&recent_log)
        .unwrap()
        .set_modified(now_sys - Duration::from_secs(5 * 86_400))
        .unwrap();

    let day1 = chrono::Local::now() - chrono::Duration::days(1);
    let day2 = chrono::Local::now();

    let mk = |msg: &str| LogRecordPayload {
        dir: dir.path().to_path_buf(),
        level: "INFO".into(),
        module: "lifecycle".into(),
        event: "heartbeat".into(),
        duration_ms: None,
        message: msg.into(),
        meta: None,
    };

    // Day 1 首次打开不触发跨天清理
    state
        .write_record_with_clock_and_dropped(mk("day1-entry"), day1, &dropped)
        .unwrap();
    assert!(expired_log.exists(), "未发生跨天轮转前过期文件尚未清理");

    // Day 2 发生跨天轮转：自动顺带清理超过 30 天的过期日志，保留近期日志
    state
        .write_record_with_clock_and_dropped(mk("day2-entry"), day2, &dropped)
        .unwrap();
    state.flush_active().unwrap();

    assert!(
        !expired_log.exists(),
        "跨天轮转后超过 30 天的旧日志必须被自动清理"
    );
    assert!(recent_log.exists(), "保留期内的近期日志必须保持完好");
    let day2_lines = read_recent_logs_in(dir.path(), 10);
    assert!(
        day2_lines
            .iter()
            .any(|l| l.contains("\"event\":\"log_retention_cleanup\"")),
        "跨天自动清理过期日志后应记录清理事件: {day2_lines:?}"
    );
}
