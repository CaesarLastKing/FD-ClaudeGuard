//! 统一状态快照存储（`SnapshotStore`）
//!
//! 职责：
//! 1. 通过安全路径 RwLock 恢复原语写入 `GuardSnapshot`（锁中毒时记录 WARN 并恢复，绝不静默丢弃熔断/唤醒更新）；
//! 2. 每次写入（`mutate` / `commit_replaced`）均在写锁临界区内严格单调自增 `rev`，彻底封死直接 `.write()` 绕过；
//! 3. 提供 `mutate_and_emit` / `mutate_and_emit_with_killswitch` / `commit_replaced_and_emit` 统一封装写入与 `guard://snapshot` 推送。

use crate::killswitch::safety::{read_rwlock_recover, write_rwlock_recover};
use crate::killswitch::KillSwitchState;
use crate::state::GuardSnapshot;
use crate::telemetry::direct_fallback::{resolve_effective_proxy_route_state, ProxyRouteState};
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
    proc_obs_seq: AtomicU64,
    proxy_obs_seq: AtomicU64,
}

impl SnapshotStore {
    pub fn new(initial: GuardSnapshot) -> Self {
        let start_rev = initial.rev;
        let start_proc_seq = initial.proc_obs_seq;
        let start_proxy_seq = initial.proxy_obs_seq;
        Self {
            inner: RwLock::new(initial),
            rev: AtomicU64::new(start_rev),
            proc_obs_seq: AtomicU64::new(start_proc_seq),
            proxy_obs_seq: AtomicU64::new(start_proxy_seq),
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

    /// 返回当前最新进程计数单调观察序号
    pub fn current_proc_obs_seq(&self) -> u64 {
        self.proc_obs_seq.load(Ordering::SeqCst)
    }

    /// 递增并返回新的进程计数单调观察序号
    pub fn bump_proc_obs_seq(&self) -> u64 {
        self.proc_obs_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 返回当前最新代理路由单调观察序号
    pub fn current_proxy_obs_seq(&self) -> u64 {
        self.proxy_obs_seq.load(Ordering::SeqCst)
    }

    /// 递增并返回新的代理路由单调观察序号
    pub fn bump_proxy_obs_seq(&self) -> u64 {
        self.proxy_obs_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 当前内存快照是否处于 ConfirmedOffline 态
    pub fn is_confirmed_offline(&self) -> bool {
        let guard = read_rwlock_recover(&self.inner, "snapshot_store", "AppState.snapshot");
        guard.proxy_route_state == ProxyRouteState::ConfirmedOffline
    }

    /// 雷达观测到代理恢复上线时立即失效旧 ConfirmedOffline 凭证并推进 `proxy_obs_seq`：
    /// 1) 异步全量预检完成前（或抢锁跳过时）立即阻断直连泄露；
    /// 2) 阻止恢复前启动的慢离线预检快照晚到倒灌。
    pub fn mark_proxy_online_observed(&self) -> u64 {
        let mut guard = write_rwlock_recover(&self.inner, "snapshot_store", "AppState.snapshot");
        let next_seq = self.bump_proxy_obs_seq();
        guard.proxy_obs_seq = next_seq;
        if guard.proxy_route_state == ProxyRouteState::ConfirmedOffline {
            guard.proxy_route_state = ProxyRouteState::Unknown;
            guard.proxy_state_observed_at_ms = 0;
        }
        next_seq
    }

    /// 在写锁临界区内执行变更并严格单调自增 `rev`，返回最新快照副本（锁中毒自动恢复写入）
    pub fn mutate<F>(&self, f: F) -> GuardSnapshot
    where
        F: FnOnce(&mut GuardSnapshot),
    {
        let mut guard = write_rwlock_recover(&self.inner, "snapshot_store", "AppState.snapshot");
        let before_procs = (
            guard.bg_claude_procs,
            guard.bg_claude_orca_procs,
            guard.bg_claude_desktop_procs,
            guard.bg_claude_cli_procs,
        );
        f(&mut guard);
        let after_procs = (
            guard.bg_claude_procs,
            guard.bg_claude_orca_procs,
            guard.bg_claude_desktop_procs,
            guard.bg_claude_cli_procs,
        );
        if after_procs != before_procs {
            guard.proc_obs_seq = self.bump_proc_obs_seq();
        }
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
        // P1-2：防耗时预检提交旧进程计数覆盖预检期间后台雷达/强杀/熔断发布的最新进程观察
        let latest_proc_seq = self.proc_obs_seq.load(Ordering::SeqCst);
        if incoming.proc_obs_seq < latest_proc_seq {
            incoming.bg_claude_procs = guard.bg_claude_procs;
            incoming.bg_claude_orca_procs = guard.bg_claude_orca_procs;
            incoming.bg_claude_desktop_procs = guard.bg_claude_desktop_procs;
            incoming.bg_claude_cli_procs = guard.bg_claude_cli_procs;
            incoming.proc_obs_seq = latest_proc_seq;
        } else {
            let incoming_procs = (
                incoming.bg_claude_procs,
                incoming.bg_claude_orca_procs,
                incoming.bg_claude_desktop_procs,
                incoming.bg_claude_cli_procs,
            );
            let guard_procs = (
                guard.bg_claude_procs,
                guard.bg_claude_orca_procs,
                guard.bg_claude_desktop_procs,
                guard.bg_claude_cli_procs,
            );
            incoming.proc_obs_seq = if incoming_procs != guard_procs {
                self.bump_proc_obs_seq()
            } else {
                latest_proc_seq
            };
        }
        // P1-1（TELEM-01 时序守卫）：
        // 1) 若 incoming.proxy_obs_seq < latest_proxy_seq：仅阻止旧离线/未决快照倒灌覆盖；
        //    若 incoming 已实测证实为有效 Online(p > 0)（例如一键修复拉起 Clash 后复检期间被雷达先推进了 proxy_obs_seq），
        //    保留 Online(p) 绝不误抹回 Unknown（Online 仅走代理，零直连风险）；
        // 2) 禁止将已过期/时钟回拨的离线快照入库。
        let latest_proxy_seq = self.proxy_obs_seq.load(Ordering::SeqCst);
        let now_ms = crate::state::now_epoch_ms();
        if incoming.proxy_obs_seq < latest_proxy_seq {
            if !matches!(incoming.proxy_route_state, ProxyRouteState::Online(p) if p > 0) {
                incoming.proxy_route_state = resolve_effective_proxy_route_state(
                    guard.proxy_route_state,
                    guard.proxy_state_observed_at_ms,
                    now_ms,
                );
                incoming.proxy_state_observed_at_ms =
                    if incoming.proxy_route_state == ProxyRouteState::Unknown {
                        0
                    } else {
                        guard.proxy_state_observed_at_ms
                    };
            }
            incoming.proxy_obs_seq = latest_proxy_seq;
        } else {
            if incoming.proxy_route_state == ProxyRouteState::ConfirmedOffline
                && resolve_effective_proxy_route_state(
                    incoming.proxy_route_state,
                    incoming.proxy_state_observed_at_ms,
                    now_ms,
                ) != ProxyRouteState::ConfirmedOffline
            {
                incoming.proxy_route_state = ProxyRouteState::Unknown;
                incoming.proxy_state_observed_at_ms = 0;
            }
            incoming.proxy_obs_seq = latest_proxy_seq;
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

    #[test]
    fn commit_replaced_preserves_newer_radar_proc_counts_when_preflight_seq_is_stale() {
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        assert_eq!(store.current_proc_obs_seq(), 0);

        // 预检在 seq=0 启动，采样到 bg_claude_procs = 0
        let started_seq = store.current_proc_obs_seq();
        let mut stale_preflight = build_initial_snapshot(&AppConfig::default());
        stale_preflight.proc_obs_seq = started_seq;
        stale_preflight.sync_claude_proc_counts(0, None);
        stale_preflight.must_passed = 12;

        // 预检耗时期间，后台雷达通过 mutate 发布了最新进程计数：1（Orca=1）
        let radar_snap = store.mutate(|s| {
            s.sync_claude_proc_counts(
                1,
                Some(crate::process::ClaudeProcHostBreakdown {
                    total: 1,
                    orca_cli: 1,
                    desktop: 0,
                    standalone_cli: 0,
                }),
            );
        });
        assert_eq!(radar_snap.bg_claude_procs, 1);
        assert_eq!(radar_snap.bg_claude_orca_procs, 1);
        assert_eq!(radar_snap.proc_obs_seq, 1);
        assert_eq!(store.current_proc_obs_seq(), 1);

        // 预检结束提交旧快照：必须继承最新雷达计数，绝不回滚为 0
        let committed = store.commit_replaced(stale_preflight, |_| {});
        assert_eq!(committed.bg_claude_procs, 1);
        assert_eq!(committed.bg_claude_orca_procs, 1);
        assert_eq!(committed.bg_claude_desktop_procs, 0);
        assert_eq!(committed.bg_claude_cli_procs, 0);
        assert_eq!(committed.proc_obs_seq, 1);
        assert_eq!(committed.must_passed, 12);

        // 后续在 seq=1 启动且期间无并发雷达变更的新预检，允许正常推进进程观察
        let mut fresh_preflight = build_initial_snapshot(&AppConfig::default());
        fresh_preflight.proc_obs_seq = store.current_proc_obs_seq();
        fresh_preflight.sync_claude_proc_counts(
            2,
            Some(crate::process::ClaudeProcHostBreakdown {
                total: 2,
                orca_cli: 0,
                desktop: 0,
                standalone_cli: 2,
            }),
        );
        let committed_fresh = store.commit_replaced(fresh_preflight, |_| {});
        assert_eq!(committed_fresh.bg_claude_procs, 2);
        assert_eq!(committed_fresh.bg_claude_cli_procs, 2);
        assert_eq!(committed_fresh.bg_claude_orca_procs, 0);
        assert_eq!(committed_fresh.proc_obs_seq, 2);
        assert_eq!(store.current_proc_obs_seq(), 2);
    }

    #[test]
    fn proxy_recovery_invalidates_offline_and_blocks_late_stale_offline_snapshot() {
        let store = SnapshotStore::new(build_initial_snapshot(&AppConfig::default()));
        let now_ms = crate::state::now_epoch_ms();

        // 1. 有效离线提交成功
        let seq0 = store.current_proxy_obs_seq();
        let mut off_snap = build_initial_snapshot(&AppConfig::default());
        off_snap.proxy_obs_seq = seq0;
        off_snap.proxy_route_state = ProxyRouteState::ConfirmedOffline;
        off_snap.proxy_state_observed_at_ms = now_ms.saturating_sub(5_000);
        let c1 = store.commit_replaced(off_snap, |_| {});
        assert_eq!(c1.proxy_route_state, ProxyRouteState::ConfirmedOffline);
        assert!(store.is_confirmed_offline());

        // 2. 离线后雷达观测到代理恢复上线：立即失效旧离线凭证并推进 proxy_obs_seq
        let seq1 = store.mark_proxy_online_observed();
        assert_eq!(seq1, seq0 + 1);
        assert!(!store.is_confirmed_offline());
        assert_eq!(store.snapshot_clone().proxy_route_state, ProxyRouteState::Unknown);

        // 3. 恢复前启动的旧离线预检快照（seq0）晚到提交：绝不倒灌 ConfirmedOffline
        let mut stale_off = build_initial_snapshot(&AppConfig::default());
        stale_off.proxy_obs_seq = seq0;
        stale_off.proxy_route_state = ProxyRouteState::ConfirmedOffline;
        stale_off.proxy_state_observed_at_ms = now_ms;
        let c2 = store.commit_replaced(stale_off, |_| {});
        assert_eq!(c2.proxy_route_state, ProxyRouteState::Unknown);
        assert_eq!(c2.proxy_obs_seq, seq1);

        // 4. 修复/并发恢复后晚到提交的有效 Online(7897)（即使携修复前旧序号 seq0）：绝不被抹回 Unknown，且同步推进到 seq1
        let mut recovered_online = build_initial_snapshot(&AppConfig::default());
        recovered_online.proxy_obs_seq = seq0;
        recovered_online.proxy_route_state = ProxyRouteState::Online(7897);
        recovered_online.proxy_state_observed_at_ms = now_ms;
        let c_on = store.commit_replaced(recovered_online, |_| {});
        assert_eq!(c_on.proxy_route_state, ProxyRouteState::Online(7897));
        assert_eq!(c_on.proxy_obs_seq, seq1);

        // 5. 探测时刻已超 5 分钟过期边界的离线快照（即使 seq 最新）：入库时自动归一化为 Unknown
        let mut expired_off = build_initial_snapshot(&AppConfig::default());
        expired_off.proxy_obs_seq = store.current_proxy_obs_seq();
        expired_off.proxy_route_state = ProxyRouteState::ConfirmedOffline;
        expired_off.proxy_state_observed_at_ms =
            now_ms.saturating_sub(crate::telemetry::direct_fallback::OFFLINE_STATE_FRESHNESS_MS + 1);
        let c3 = store.commit_replaced(expired_off, |_| {});
        assert_eq!(c3.proxy_route_state, ProxyRouteState::Unknown);
        assert_eq!(c3.proxy_state_observed_at_ms, 0);
    }
}
