//! 统一状态快照存储（`SnapshotStore`）
//!
//! 职责：
//! 1. 通过安全路径 RwLock 恢复原语写入 `GuardSnapshot`（锁中毒时记录 WARN 并恢复，绝不静默丢弃熔断/唤醒更新）；
//! 2. 每次写入（`mutate` / `commit_replaced`）均在写锁临界区内严格单调自增 `rev`，彻底封死直接 `.write()` 绕过；
//! 3. 提供 `mutate_and_emit` / `mutate_and_emit_with_killswitch` / `commit_replaced_and_emit` 统一封装写入与 `guard://snapshot` 推送。

use crate::killswitch::safety::{read_rwlock_recover, write_rwlock_recover};
use crate::killswitch::KillSwitchState;
use crate::state::GuardSnapshot;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LockResult, RwLock, RwLockReadGuard, TryLockResult};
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

    /// 非阻塞只读尝试
    pub fn try_read(&self) -> TryLockResult<RwLockReadGuard<'_, GuardSnapshot>> {
        self.inner.try_read()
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

    /// 整包替换提交（预检/修复/换节点统一收口）：写锁内保留已有本地额度、执行最新安全态覆盖回调并严格单调自增 `rev`
    pub fn commit_replaced<F>(&self, mut incoming: GuardSnapshot, overlay: F) -> GuardSnapshot
    where
        F: FnOnce(&mut GuardSnapshot),
    {
        let mut guard = write_rwlock_recover(&self.inner, "snapshot_store", "AppState.snapshot");
        if incoming.quota_stamp_short.is_empty() && !guard.quota_stamp_short.is_empty() {
            incoming.quota_five_hour_pct = guard.quota_five_hour_pct;
            incoming.quota_five_hour_expired = guard.quota_five_hour_expired;
            incoming.quota_five_hour_resets_at = guard.quota_five_hour_resets_at.clone();
            incoming.quota_seven_day_pct = guard.quota_seven_day_pct;
            incoming.quota_seven_day_resets_at = guard.quota_seven_day_resets_at.clone();
            incoming.quota_source_label = guard.quota_source_label.clone();
            incoming.quota_stamp_short = guard.quota_stamp_short.clone();
            incoming.quota_stamp_tooltip = guard.quota_stamp_tooltip.clone();
        }
        overlay(&mut incoming);
        let next_rev = self.rev.fetch_add(1, Ordering::SeqCst) + 1;
        incoming.rev = next_rev;
        *guard = incoming;
        guard.clone()
    }

    /// 整包替换提交并在放锁后推送 `guard://snapshot`
    pub fn commit_replaced_and_emit<F>(
        &self,
        app: &AppHandle,
        incoming: GuardSnapshot,
        overlay: F,
    ) -> GuardSnapshot
    where
        F: FnOnce(&mut GuardSnapshot),
    {
        let snap = self.commit_replaced(incoming, overlay);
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
            let mut g = poisoned_ref.inner.write().unwrap();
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

    #[test]
    fn commit_replaced_preserves_quota_applies_overlay_and_advances_rev() {
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        let _ = store.mutate(|s| {
            s.quota_five_hour_pct = Some(42);
            s.quota_stamp_short = "5h 42%".into();
        });
        assert_eq!(store.current_rev(), 1);

        let mut incoming = build_initial_snapshot(&AppConfig::default());
        incoming.rev = 0;
        let committed = store.commit_replaced(incoming, |s| {
            s.kill_switch_active = true;
            s.status_label = "已自动熔断".into();
        });
        assert_eq!(committed.rev, 2);
        assert_eq!(committed.quota_five_hour_pct, Some(42));
        assert_eq!(committed.quota_stamp_short, "5h 42%");
        assert!(committed.kill_switch_active);
        assert_eq!(store.snapshot_clone().rev, 2);
    }
}
