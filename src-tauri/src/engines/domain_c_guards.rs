//! 域 C 公共状态与并发守卫纯逻辑模块（C2 / C3 / C9 / C10），收口自 `lib.rs` 以守住体积红线并支持离线单元测试。

use crate::process::KillHoldSnapshot;
use crate::state::{GuardSnapshot, HudEventLine};
use crate::watchdog::{LogEvent, LogStats};
use std::time::{Duration, Instant};

/// C2：一键网络急救等待 `preflight_gate` 的硬超时时长，防止体检卡慢时急救无限阻塞
pub const NETWORK_RESCUE_GATE_TIMEOUT: Duration = Duration::from_secs(10);

/// C2：带硬超时获取 `preflight_gate`，超时记录结构化失败日志并返回用户可理解提示
pub async fn acquire_preflight_gate_with_timeout<'a>(
    gate: &'a tokio::sync::Mutex<()>,
    timeout: Duration,
    op_label: &str,
) -> Result<tokio::sync::MutexGuard<'a, ()>, String> {
    let started = Instant::now();
    match tokio::time::timeout(timeout, gate.lock()).await {
        Ok(guard) => Ok(guard),
        Err(_) => {
            let secs = timeout.as_secs().max(1);
            let msg = format!(
                "{op_label}等待体检/修复互斥锁超时（>{secs} 秒），当前后台仍有体检或配置写入未结束，请稍候重试。"
            );
            crate::logger::log_failure(
                "rollback",
                "preflight_gate_timeout",
                "timeout",
                Some(started.elapsed().as_millis() as u64),
                &msg,
                Some(serde_json::json!({ "op": op_label, "timeoutSecs": secs })),
            );
            Err(msg)
        }
    }
}

/// C3：安全启动前校验是否存在进行中的防复活事务锁（备份/还原/切节点/熔断），存在时拒绝启动并给出原因
pub fn check_safe_launch_tx_lock_guard(kh_snap: &KillHoldSnapshot) -> Result<(), String> {
    if !kh_snap.tx_locked {
        return Ok(());
    }
    let detail = if kh_snap.reason.trim().is_empty() {
        "正在执行备份、还原、切节点或熔断保护事务"
    } else {
        kh_snap.reason.trim()
    };
    Err(format!(
        "启动门禁拦截：当前存在进行中的防复活事务锁（{detail}），请等待该事务完成后再安全启动 Claude。"
    ))
}

/// C9：将 ND-02 非预期节点变更告警写入 `GuardSnapshot`（供 `try_lock` 前落盘与体检后回填复用，绝不静默丢弃）
pub fn apply_nd02_warn_to_snapshot(snap: &mut GuardSnapshot, warn_msg: &str, time_hhmm: &str) {
    snap.node_drift_warn = true;
    if snap.health_level == "ok" {
        snap.health_level = "warn".into();
        snap.status_label = "节点被外部变更".into();
    }
    if snap
        .hud_events
        .first()
        .is_none_or(|e| e.message != warn_msg)
    {
        snap.hud_events.insert(
            0,
            HudEventLine {
                message: warn_msg.to_string(),
                time: time_hhmm.to_string(),
                level: "warn".into(),
                target_tab: "nodes".into(),
            },
        );
        snap.hud_events.truncate(4);
    }
}

/// C10：将已扫描好的日志分析结果原地应用到 `GuardSnapshot`，消除多处重复拼接与重复扫盘
pub fn apply_log_analysis_to_snapshot(
    snap: &mut GuardSnapshot,
    events: &[LogEvent],
    stats: &LogStats,
) {
    snap.unread_log_anomalies = stats.total_anomalies;
    snap.unread_log_critical = stats.critical_count;
    snap.unread_log_warnings = stats.warning_count;
    for ev in events.iter().filter(|e| e.anomaly && !e.acked) {
        if let Some(ref rid) = ev.rule_id {
            if !snap.triggered_playbook_ids.iter().any(|x| x == rid) {
                snap.triggered_playbook_ids.push(rid.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::snapshot_store::SnapshotStore;
    use crate::state::build_initial_snapshot;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn c2_preflight_gate_timeout_returns_error_when_held_and_succeeds_after_release() {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let held = gate.lock().await;

        let err = acquire_preflight_gate_with_timeout(
            &gate,
            Duration::from_millis(60),
            "一键网络急救",
        )
        .await
        .expect_err("持锁期间急救等待必须按超时退出，不得无限阻塞");
        assert!(err.contains("超时"), "错误提示须明确说明超时: {err}");

        drop(held);

        let guard = acquire_preflight_gate_with_timeout(
            &gate,
            Duration::from_millis(200),
            "一键网络急救",
        )
        .await
        .expect("释放锁后必须能立即获取互斥锁");
        drop(guard);
    }

    #[test]
    fn c3_safe_launch_rejects_when_tx_lock_held() {
        let locked = KillHoldSnapshot {
            active: true,
            remaining_secs: 0,
            blocked_count: 0,
            tx_locked: true,
            reason: "快照还原中".into(),
        };
        let err = check_safe_launch_tx_lock_guard(&locked)
            .expect_err("存在事务锁时安全启动必须拒绝");
        assert!(err.contains("快照还原中"), "拒绝提示须包含事务锁原因: {err}");

        let countdown_only = KillHoldSnapshot {
            active: true,
            remaining_secs: 30,
            blocked_count: 0,
            tx_locked: false,
            reason: "手动强杀".into(),
        };
        assert!(
            check_safe_launch_tx_lock_guard(&countdown_only).is_ok(),
            "仅倒计时无事务锁时允许安全启动"
        );
    }

    #[tokio::test]
    async fn c9_nd02_warn_persists_in_snapshot_even_when_preflight_gate_busy() {
        let gate = tokio::sync::Mutex::new(());
        let _busy = gate.lock().await;
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        store.mutate(|s| {
            s.health_level = "ok".into();
            s.status_label = "守护正常".into();
        });

        let warn_msg = "锁定节点被外部切换为 HK-01";
        // 先写快照再尝试抢锁：即使锁忙也绝不丢弃告警
        store.mutate(|snap| apply_nd02_warn_to_snapshot(snap, warn_msg, "12:34"));
        let locked = gate.try_lock();
        assert!(locked.is_err(), "前置条件：preflight_gate 处于忙碌态");

        let snap = store.snapshot_clone();
        assert!(snap.node_drift_warn);
        assert_eq!(snap.health_level, "warn");
        assert_eq!(snap.status_label, "节点被外部变更");
        assert_eq!(snap.hud_events[0].message, warn_msg);

        // 已处于 danger 熔断态时不被降级为 warn
        store.mutate(|s| {
            s.health_level = "danger".into();
            s.status_label = "已自动熔断".into();
        });
        store.mutate(|snap| apply_nd02_warn_to_snapshot(snap, "二次变更", "12:35"));
        let snap2 = store.snapshot_clone();
        assert_eq!(snap2.health_level, "danger");
        assert_eq!(snap2.hud_events[0].message, "二次变更");
    }

    #[tokio::test]
    async fn c10_single_blocking_scan_reuses_result_without_double_scan() {
        let scan_calls = Arc::new(AtomicUsize::new(0));
        let scan_calls_bg = Arc::clone(&scan_calls);
        let (events, stats) = tokio::task::spawn_blocking(move || {
            scan_calls_bg.fetch_add(1, Ordering::SeqCst);
            let ev = LogEvent {
                id: "ev-1".into(),
                rule_id: Some("pb_pay".into()),
                anomaly: true,
                simulated: false,
                acked: false,
                level: "fail".into(),
                tag: "账号连坐".into(),
                time: "2026-12-22 10:00:00".into(),
                file: "main.log:1".into(),
                line: 1,
                title: "跨账号竞态".into(),
                cause: String::new(),
                context: String::new(),
                repeat_count: 1,
                collapsed_ids: Vec::new(),
                attribution_clue: None,
            };
            let st = LogStats {
                total_anomalies: 1,
                critical_count: 1,
                warning_count: 0,
                ..Default::default()
            };
            (vec![ev], st)
        })
        .await
        .expect("spawn_blocking join");

        // 复用首次结果直接原地写入快照，严禁二次扫描
        let mut snap = build_initial_snapshot(&AppConfig::default());
        apply_log_analysis_to_snapshot(&mut snap, &events, &stats);
        apply_log_analysis_to_snapshot(&mut snap, &events, &stats);

        assert_eq!(scan_calls.load(Ordering::SeqCst), 1, "同一轮仅允许扫描 1 次");
        assert_eq!(snap.unread_log_anomalies, 1);
        assert_eq!(snap.unread_log_critical, 1);
        assert_eq!(snap.triggered_playbook_ids, vec!["pb_pay".to_string()]);
    }
}
