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

/// 清空内存快照中的本地额度展示字段（FIX-05：供桌面端/CLI 凭据清理及账号切换共用）
pub fn clear_quota_fields(s: &mut GuardSnapshot) {
    s.quota_five_hour_pct = None;
    s.quota_five_hour_expired = false;
    s.quota_five_hour_resets_at = None;
    s.quota_seven_day_pct = None;
    s.quota_seven_day_resets_at = None;
    s.quota_source_label.clear();
    s.quota_stamp_short.clear();
    s.quota_stamp_tooltip.clear();
}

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

    /// 整包替换提交（预检/修复/换节点统一收口）：写锁内保留已有本地额度与未重算的实时流量异常、执行最新安全态覆盖回调并严格单调自增 `rev`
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
        // FIX-05：当 incoming 为默认 0 且未显式重算实时流量时，继承内存最新 live_flow_anomalies / active_flow_anomalies 防闪烁归零
        if !incoming.flow_anomalies_evaluated
            && incoming.live_flow_anomalies == 0
            && (guard.live_flow_anomalies > 0 || guard.active_flow_anomalies > 0)
        {
            incoming.live_flow_anomalies = guard.live_flow_anomalies;
            let node_issue = usize::from(incoming.node_down || incoming.node_drift_warn);
            if incoming.active_flow_anomalies == 0 {
                incoming.active_flow_anomalies = guard
                    .active_flow_anomalies
                    .max(incoming.live_flow_anomalies.saturating_add(node_issue));
            } else {
                incoming.active_flow_anomalies = incoming
                    .active_flow_anomalies
                    .max(incoming.live_flow_anomalies.saturating_add(node_issue));
            }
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

    #[test]
    fn commit_replaced_interleaved_with_background_quota_upgrade_keeps_latest_65_pct() {
        // P1-01 用例 A：初始 42% → 预检构造空额度 incoming → 后台 mutate 更新至 65% → 预检 commit_replaced 提交后保持 65%
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        let s_init = store.mutate(|s| {
            s.quota_five_hour_pct = Some(42);
            s.quota_seven_day_pct = Some(15);
            s.quota_source_label = "实时会话".into();
            s.quota_stamp_short = "5h 42%".into();
            s.quota_stamp_tooltip = "5h 已用 42%".into();
        });
        assert_eq!(s_init.rev, 1);

        // 预检在写锁外构造空额度的新快照（严禁提前拷入旧 42%）
        let mut preflight_incoming = build_initial_snapshot(&AppConfig::default());
        preflight_incoming.must_passed = 12;
        assert!(preflight_incoming.quota_stamp_short.is_empty());

        // 预检耗时期间，后台额度轮询完成并写入最新 65%
        let s_bg = store.mutate(|s| {
            s.quota_five_hour_pct = Some(65);
            s.quota_seven_day_pct = Some(28);
            s.quota_source_label = "实时会话".into();
            s.quota_stamp_short = "5h 65%".into();
            s.quota_stamp_tooltip = "5h 已用 65%".into();
        });
        assert_eq!(s_bg.rev, 2);

        // 预检收尾提交 commit_replaced：必须在写锁临界区内继承最新 65% 且 rev 单调自增为 3
        let committed = store.commit_replaced(preflight_incoming, |_| {});
        assert_eq!(committed.rev, 3);
        assert!(committed.rev > s_bg.rev);
        assert_eq!(committed.must_passed, 12);
        assert_eq!(committed.quota_five_hour_pct, Some(65));
        assert_eq!(committed.quota_seven_day_pct, Some(28));
        assert_eq!(committed.quota_stamp_short, "5h 65%");
        assert_eq!(committed.quota_stamp_tooltip, "5h 已用 65%");
        assert_eq!(store.snapshot_clone().quota_five_hour_pct, Some(65));
    }

    #[test]
    fn commit_replaced_interleaved_with_account_switch_clear_never_resurrects_old_quota() {
        // P1-01 用例 B：初始 42% → 预检构造空额度 incoming → 后台切号清空额度 → 预检提交后必须保持为空，旧 42% 绝不复活
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        let s_init = store.mutate(|s| {
            s.quota_five_hour_pct = Some(42);
            s.quota_seven_day_pct = Some(18);
            s.quota_source_label = "实时会话".into();
            s.quota_stamp_short = "5h 42%".into();
            s.quota_stamp_tooltip = "5h 已用 42%".into();
        });
        assert_eq!(s_init.rev, 1);

        let mut preflight_incoming = build_initial_snapshot(&AppConfig::default());
        preflight_incoming.must_passed = 12;

        // 后台检测到账号切换，通过 mutate 清空当前内存快照额度
        let s_cleared = store.mutate(clear_quota_fields);
        assert_eq!(s_cleared.rev, 2);

        let committed = store.commit_replaced(preflight_incoming, |_| {});
        assert_eq!(committed.rev, 3);
        assert_eq!(committed.quota_five_hour_pct, None);
        assert_eq!(committed.quota_seven_day_pct, None);
        assert!(committed.quota_stamp_short.is_empty());
        assert!(committed.quota_source_label.is_empty());
        assert!(store.snapshot_clone().quota_stamp_short.is_empty());
    }

    #[test]
    fn fix05_commit_replaced_preserves_unevaluated_flow_anomalies_and_allows_evaluated_clear() {
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        let _ = store.mutate(|s| {
            s.live_flow_anomalies = 2;
            s.active_flow_anomalies = 3;
        });

        // 1. 未显式重算流量的默认 0 快照提交时，必须保留 live_flow_anomalies=2 与 active_flow_anomalies=3 防闪烁归零
        let unevaluated = build_initial_snapshot(&AppConfig::default());
        assert!(!unevaluated.flow_anomalies_evaluated);
        let kept = store.commit_replaced(unevaluated, |_| {});
        assert_eq!(kept.live_flow_anomalies, 2);
        assert_eq!(kept.active_flow_anomalies, 3);

        // 2. 真实完成流量评估且连接异常已清零（flow_anomalies_evaluated=true）时，允许正常清零
        let mut evaluated_zero = build_initial_snapshot(&AppConfig::default());
        evaluated_zero.flow_anomalies_evaluated = true;
        evaluated_zero.live_flow_anomalies = 0;
        evaluated_zero.active_flow_anomalies = 0;
        let cleared = store.commit_replaced(evaluated_zero, |_| {});
        assert_eq!(cleared.live_flow_anomalies, 0);
        assert_eq!(cleared.active_flow_anomalies, 0);
    }
}
