use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// 唤醒预阻断防火墙规则释放策略（显式区分「按世代释放」与「显式强制全量释放」，杜绝 `Option<u64>` 为 `None` 时静默放行）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeReleasePolicy {
    /// 仅当当前世代号严格等于预期世代号时才允许释放（供唤醒恢复协程、瞬断缓冲盾使用）
    IfGen(u64),
    /// 仅限 `set_wake_preblock_rule(false)` 等显式无条件清理调用：入口立即递增世代号并记录新世代，
    /// 释放完成后仍须复核世代未再次被外部推进，才允许清空阶段 1 缓存。
    ForceReleaseAll,
}

/// Fail-Closed 世代号放行判据：
/// - `expected_gen` 为 `None` 时一律按拦截处理（返回 `false`），绝不因缺世代号而静默放行释放；
/// - `expected_gen` 为 `Some(g)` 时，仅当 `g == current_gen` 才放行（返回 `true`）。
pub(crate) fn should_allow_gen_gated_release(expected_gen: Option<u64>, current_gen: u64) -> bool {
    match expected_gen {
        Some(g) => g == current_gen,
        None => false,
    }
}

/// 安全路径 Mutex 获取：若锁因他处 panic 中毒，记录 WARN 日志并通过 `into_inner()` 恢复写入，
/// 绝不因 `if let Ok(...)` 静默跳过熔断/预阻断等关键安全状态写入。
pub(crate) fn lock_mutex_recover<'a, T>(
    lock: &'a Mutex<T>,
    module: &str,
    lock_name: &str,
) -> MutexGuard<'a, T> {
    lock.lock().unwrap_or_else(|poisoned| {
        crate::logger::log_warn(
            module,
            format!("检测到安全路径 Mutex 锁中毒 ({lock_name})，已通过 into_inner 恢复并继续执行"),
        );
        poisoned.into_inner()
    })
}

/// 安全路径 RwLock 写锁获取：中毒时记录 WARN 日志并通过 `into_inner()` 恢复写入。
pub(crate) fn write_rwlock_recover<'a, T>(
    lock: &'a RwLock<T>,
    module: &str,
    lock_name: &str,
) -> RwLockWriteGuard<'a, T> {
    lock.write().unwrap_or_else(|poisoned| {
        crate::logger::log_warn(
            module,
            format!("检测到安全路径 RwLock 写锁中毒 ({lock_name})，已通过 into_inner 恢复并继续写入"),
        );
        poisoned.into_inner()
    })
}

/// 安全路径 RwLock 读锁获取：中毒时记录 WARN 日志并通过 `into_inner()` 恢复读取。
pub(crate) fn read_rwlock_recover<'a, T>(
    lock: &'a RwLock<T>,
    module: &str,
    lock_name: &str,
) -> RwLockReadGuard<'a, T> {
    lock.read().unwrap_or_else(|poisoned| {
        crate::logger::log_warn(
            module,
            format!("检测到安全路径 RwLock 读锁中毒 ({lock_name})，已通过 into_inner 恢复并继续读取"),
        );
        poisoned.into_inner()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::KillSwitchState;
    use std::sync::Arc;

    #[test]
    fn gen_gated_release_blocks_when_expected_gen_is_none_or_mismatched() {
        // 缺失世代号（None）必须 Fail-Closed 拦截（返回 false），绝不放行
        assert!(!should_allow_gen_gated_release(None, 0));
        assert!(!should_allow_gen_gated_release(None, 1));
        assert!(!should_allow_gen_gated_release(None, 42));

        // 过期世代号（旧唤醒窗/旧熔断事务）必须拦截
        assert!(!should_allow_gen_gated_release(Some(3), 4));
        assert!(!should_allow_gen_gated_release(Some(0), 1));

        // 仅世代号完全一致时才放行
        assert!(should_allow_gen_gated_release(Some(7), 7));
    }

    #[test]
    fn poisoned_rwlock_recovers_and_writes_killswitch_state() {
        let ks_lock = Arc::new(RwLock::new(KillSwitchState::default()));
        let poison_target = ks_lock.clone();
        let _ = std::thread::spawn(move || {
            let mut g = poison_target.write().unwrap();
            g.reason = "before_panic".into();
            panic!("模拟熔断持锁期间 panic 导致 RwLock 中毒");
        })
        .join();
        assert!(ks_lock.is_poisoned(), "前置条件：RwLock 应已处于 poisoned 状态");

        // 恢复写锁并写入最新熔断激活态，绝不静默跳过
        {
            let mut guard = write_rwlock_recover(&ks_lock, "killswitch", "test_ks");
            guard.active = true;
            guard.firewall_applied = true;
            guard.reason = "poison_recovered_hot_killswitch".into();
        }
        let after = read_rwlock_recover(&ks_lock, "killswitch", "test_ks");
        assert!(after.active);
        assert!(after.firewall_applied);
        assert_eq!(after.reason, "poison_recovered_hot_killswitch");
    }

    #[test]
    fn poisoned_mutex_recovers_and_preserves_write_ability() {
        let m = Arc::new(Mutex::new(Vec::<String>::new()));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let mut g = m2.lock().unwrap();
            g.push("stale".into());
            panic!("模拟唤醒预阻断锁中毒");
        })
        .join();
        assert!(m.is_poisoned());

        let mut recovered = lock_mutex_recover(&m, "killswitch", "test_wake_targets");
        recovered.push("active_rule".into());
        assert_eq!(recovered.as_slice(), &["stale", "active_rule"]);
    }
}
