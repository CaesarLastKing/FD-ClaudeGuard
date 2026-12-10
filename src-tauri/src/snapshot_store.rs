//! 统一状态快照存储（`SnapshotStore`）
//!
//! 职责：
//! 1. 通过安全路径 RwLock 恢复原语写入 `GuardSnapshot`（锁中毒时记录 WARN 并恢复，绝不静默丢弃熔断/唤醒更新）；
//! 2. 每次 `mutate` 在持写锁期间严格单调自增 `rev` 并写入 `snap.rev`，供前端 `guardStore` 按 `rev` 丢弃乱序旧事件；
//! 3. 提供 `mutate_and_emit` / `mutate_and_emit_with_killswitch` 统一封装写入与 `guard://snapshot` 推送。
//!
//! 本次已迁移至 `SnapshotStore::mutate*` 的写入点（全部安全关键路径）：
//! - 残留防火墙冷启动拉齐熔断态（`reconcile_residual_firewall_killswitch_state`）
//! - 手动触发熔断（`trigger_killswitch`）与统一解除熔断（`finalize_killswitch_cleared`）
//! - 唤醒/切网安全窗超时转 4 层熔断（`spawn_background_engines` 1A 唤醒协程）
//! - 运行中代理失守热熔断 / ND-02 节点跳变热熔断 / 500ms 防裸奔热熔断 / 90s 禁区漂移热熔断
//! - 防复活持续盯防锁全路径（`start_kill_hold_internal`、`acquire_kill_hold_tx`、`release_kill_hold_tx`、`release_kill_hold_internal`、`kill_hold` 后台轮询）
//!
//! TODO(snapshot-store): 后续迭代可逐步迁移的其余非熔断写入点（当前通过兼容 `.write()` 保持原行为）：
//! - 预检刷新与一键修复写快照（`run_preflight_checks`、`fix_preflight_item`、`fix_all_preflight_items`、`run_background_preflight_refresh_with_policy`）
//! - 节点切换与急救/回滚刷新快照（`switch_claude_node`、`rollback_*`、`run_network_emergency_rescue`）
//! - 额度同步、日志消警、流量消警与普通进程数变更写快照（`ack_log_events`、`ack_live_flow_anomalies`、500ms 进程计数更新）

use crate::killswitch::safety::{read_rwlock_recover, write_rwlock_recover};
use crate::killswitch::KillSwitchState;
use crate::state::GuardSnapshot;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LockResult, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockResult};
use tauri::{AppHandle, Emitter};

pub struct SnapshotStore {
    inner: RwLock<GuardSnapshot>,
    rev: AtomicU64,
}

impl SnapshotStore {
    pub fn new(initial: GuardSnapshot) -> Self {
        let start_rev = initial.rev;
        Self {
            inner: RwLock::new(initial),
            rev: AtomicU64::new(start_rev),
        }
    }

    /// 兼容未迁移路径的只读访问
    pub fn read(&self) -> LockResult<RwLockReadGuard<'_, GuardSnapshot>> {
        self.inner.read()
    }

    /// 兼容未迁移路径的非阻塞只读尝试
    pub fn try_read(&self) -> TryLockResult<RwLockReadGuard<'_, GuardSnapshot>> {
        self.inner.try_read()
    }

    /// 兼容未迁移路径的写锁访问
    pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, GuardSnapshot>> {
        self.inner.write()
    }

    /// 安全读取当前快照（锁中毒时自动恢复并记录 WARN）
    pub fn snapshot_clone(&self) -> GuardSnapshot {
        read_rwlock_recover(&self.inner, "snapshot_store", "AppState.snapshot").clone()
    }

    /// 返回当前最新快照单调版本号
    pub fn current_rev(&self) -> u64 {
        self.rev.load(Ordering::SeqCst)
    }

    /// 在写锁临界区内执行变更并严格单调自增 `rev`，返回最新快照副本（锁中毒自动恢复写入）
    pub fn mutate<F>(&self, f: F) -> GuardSnapshot
    where
        F: FnOnce(&mut GuardSnapshot),
    {
        let mut guard = write_rwlock_recover(&self.inner, "snapshot_store", "AppState.snapshot");
        f(&mut guard);
        let next_rev = self.rev.fetch_add(1, Ordering::SeqCst) + 1;
        guard.rev = next_rev;
        guard.clone()
    }

    /// 统一写入快照、自增 `rev` 并推送 `guard://snapshot` 事件
    pub fn mutate_and_emit<F>(&self, app: &AppHandle, f: F) -> GuardSnapshot
    where
        F: FnOnce(&mut GuardSnapshot),
    {
        let snap = self.mutate(f);
        let _ = app.emit("guard://snapshot", snap.clone());
        snap
    }

    /// 熔断态统一收口：先写入快照并自增 `rev`，再同序推送 `guard://killswitch` 与 `guard://snapshot`
    pub fn mutate_and_emit_with_killswitch<F>(
        &self,
        app: &AppHandle,
        ks: &KillSwitchState,
        f: F,
    ) -> GuardSnapshot
    where
        F: FnOnce(&mut GuardSnapshot),
    {
        let snap = self.mutate(f);
        let _ = app.emit("guard://killswitch", ks.clone());
        let _ = app.emit("guard://snapshot", snap.clone());
        snap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::state::build_initial_snapshot;
    use std::sync::Arc;

    #[test]
    fn snapshot_store_mutate_increments_rev_monotonically() {
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        assert_eq!(store.current_rev(), 0);

        let s1 = store.mutate(|s| {
            s.kill_switch_active = true;
            s.status_label = "已自动熔断".into();
        });
        assert_eq!(s1.rev, 1);
        assert!(s1.kill_switch_active);

        let s2 = store.mutate(|s| {
            s.kill_switch_active = false;
            s.status_label = "守护正常".into();
        });
        assert_eq!(s2.rev, 2);
        assert!(!s2.kill_switch_active);
        assert_eq!(store.current_rev(), 2);
        assert_eq!(store.snapshot_clone().rev, 2);
    }

    #[test]
    fn snapshot_store_recovers_after_rwlock_poison_and_continues_writing() {
        let store = Arc::new(SnapshotStore::new(build_initial_snapshot(
            &AppConfig::default(),
        )));
        let _ = store.mutate(|s| s.bg_claude_procs = 3);
        assert_eq!(store.current_rev(), 1);

        let poisoned_ref = store.clone();
        let _ = std::thread::spawn(move || {
            let mut g = poisoned_ref.write().unwrap();
            g.status_label = "mid_panic".into();
            panic!("模拟写入快照期间 panic 导致锁中毒");
        })
        .join();
        assert!(store.inner.is_poisoned());

        let recovered = store.mutate(|s| {
            s.kill_switch_active = true;
            s.health_level = "danger".into();
            s.status_label = "已自动熔断".into();
        });
        assert_eq!(recovered.rev, 2);
        assert!(recovered.kill_switch_active);
        assert_eq!(recovered.status_label, "已自动熔断");
    }
}
