//! C3 & C4：`KillHoldController::release()` 不得清除事务锁 `tx_lock_count`，且 `active` / `txLocked` 序列化字段准确。

use super::KillHoldController;
use std::time::{Duration, Instant};

#[test]
fn c3_release_does_not_clear_active_tx_lock_count() {
    let mut ctrl = KillHoldController::default();
    let t0 = Instant::now();

    ctrl.start_hold(45, "手动强杀", t0);
    ctrl.acquire_tx_lock("快照还原进行中", t0);

    // 即使外部误调用 release()，也仅清除倒计时，绝不清除事务锁
    ctrl.release();
    let during = ctrl.snapshot_and_sweep(t0);
    assert!(during.active, "事务锁存在时 active 必须保持 true");
    assert!(during.tx_locked, "release() 绝不得清零 tx_lock_count");
    assert_eq!(during.remaining_secs, 0, "倒计时已被清除");
    assert_eq!(during.reason, "快照还原进行中", "事务锁原因必须保留");

    // 合法路径（如熔断解除、还原结束）调用 release_tx_lock 后正确归零
    ctrl.release_tx_lock(None, t0 + Duration::from_secs(1));
    let after = ctrl.snapshot_and_sweep(t0 + Duration::from_secs(1));
    assert!(!after.active, "事务锁合法释放后 active 必须归 false");
    assert!(!after.tx_locked, "事务锁合法释放后 tx_locked 必须归 false");
    assert_eq!(after.remaining_secs, 0);
}

#[test]
fn c3_nested_tx_locks_survive_release_until_all_released() {
    let mut ctrl = KillHoldController::default();
    let t0 = Instant::now();
    ctrl.acquire_tx_lock("熔断事务锁定", t0);
    ctrl.acquire_tx_lock("快照备份锁定", t0);

    ctrl.release();
    let s1 = ctrl.snapshot_and_sweep(t0);
    assert!(s1.active && s1.tx_locked);

    ctrl.release_tx_lock(None, t0);
    let s2 = ctrl.snapshot_and_sweep(t0);
    assert!(s2.active && s2.tx_locked, "仍剩 1 层事务锁时必须保持锁定");

    ctrl.release_tx_lock(None, t0);
    let s3 = ctrl.snapshot_and_sweep(t0);
    assert!(!s3.active && !s3.tx_locked, "全部事务锁释放后正确归零");
}

#[test]
fn c4_kill_hold_snapshot_serializes_active_and_tx_locked_accurately() {
    let mut ctrl = KillHoldController::default();
    let t0 = Instant::now();
    ctrl.acquire_tx_lock("备份清理事务锁定", t0);
    let snap = ctrl.snapshot_and_sweep(t0);
    let json = serde_json::to_value(&snap).expect("serialize KillHoldSnapshot");
    assert_eq!(json["active"], serde_json::json!(true));
    assert_eq!(json["txLocked"], serde_json::json!(true));

    ctrl.release_tx_lock(None, t0);
    let cleared = ctrl.snapshot_and_sweep(t0);
    let json_cleared = serde_json::to_value(&cleared).expect("serialize cleared KillHoldSnapshot");
    assert_eq!(json_cleared["active"], serde_json::json!(false));
    assert_eq!(json_cleared["txLocked"], serde_json::json!(false));
}
