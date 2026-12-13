use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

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

/// 安全路径 Mutex 获取：若锁因他处 panic 中毒，记录 WARN 日志、清除 poison 标志并通过 `into_inner()` 恢复写入，
/// 绝不因 `if let Ok(...)` 静默跳过熔断/预阻断等关键安全状态写入。
pub(crate) fn lock_mutex_recover<'a, T>(
    lock: &'a Mutex<T>,
    module: &str,
    lock_name: &str,
) -> MutexGuard<'a, T> {
    lock.lock().unwrap_or_else(|poisoned| {
        crate::logger::log_warn(
            module,
            format!("检测到安全路径 Mutex 锁中毒 ({lock_name})，已通过 into_inner 恢复并清除 poison 标志"),
        );
        lock.clear_poison();
        poisoned.into_inner()
    })
}

/// 安全路径 RwLock 写锁获取：中毒时记录 WARN 日志、清除 poison 标志并通过 `into_inner()` 恢复写入。
pub(crate) fn write_rwlock_recover<'a, T>(
    lock: &'a RwLock<T>,
    module: &str,
    lock_name: &str,
) -> RwLockWriteGuard<'a, T> {
    lock.write().unwrap_or_else(|poisoned| {
        crate::logger::log_warn(
            module,
            format!("检测到安全路径 RwLock 写锁中毒 ({lock_name})，已通过 into_inner 恢复并清除 poison 标志"),
        );
        lock.clear_poison();
        poisoned.into_inner()
    })
}

/// 安全路径 RwLock 读锁获取：中毒时记录 WARN 日志、清除 poison 标志并通过 `into_inner()` 恢复读取。
pub(crate) fn read_rwlock_recover<'a, T>(
    lock: &'a RwLock<T>,
    module: &str,
    lock_name: &str,
) -> RwLockReadGuard<'a, T> {
    lock.read().unwrap_or_else(|poisoned| {
        crate::logger::log_warn(
            module,
            format!("检测到安全路径 RwLock 读锁中毒 ({lock_name})，已通过 into_inner 恢复并清除 poison 标志"),
        );
        lock.clear_poison();
        poisoned.into_inner()
    })
}

/// 可按世代号随时中断的外部命令执行原语：
/// 在等待子进程结束期间按 `poll_interval` 轮询 `should_continue()`；
/// 一旦新休眠/新世代到来导致 `should_continue()` 返回 `false`，立即 `kill()` + `wait()` 回收子进程并返回 `false`，
/// 彻底避免慢速 PowerShell 持 `WAKE_RULE_OP_LOCK` 阻塞睡前 2s 硬窗口或 800ms 瞬断缓冲盾。
pub(crate) fn run_interruptible_command<F>(
    cmd: &mut Command,
    mut should_continue: F,
    poll_interval: Duration,
) -> bool
where
    F: FnMut() -> bool,
{
    if !should_continue() {
        return false;
    }
    let mut child = match cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(c) => c,
        Err(e) => {
            super::obs::swallow("killswitch", "interruptible_spawn_failed", "spawn_failed", &e);
            return false;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if !should_continue() {
                    // kill/wait 失败仅意味着子进程已自行退出，无需处理
                    let _ = child.kill();
                    let _ = child.wait();
                    super::obs::note("INFO", "killswitch", "interruptible_aborted", "", None, "外部命令因世代推进被打断并回收", None);
                    return false;
                }
                std::thread::sleep(poll_interval);
            }
            Err(e) => {
                super::obs::swallow("killswitch", "interruptible_wait_failed", "io_error", &e);
                let _ = child.kill(); // 句柄已异常，尽力回收；失败无可补救
                let _ = child.wait();
                return false;
            }
        }
    }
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
        drop(recovered);
        assert!(!m.is_poisoned(), "clear_poison 后后续普通 lock() 必须恢复正常");
    }

    #[cfg(windows)]
    #[test]
    fn interruptible_command_aborts_slow_child_promptly_on_generation_bump() {
        use std::os::windows::process::CommandExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;

        let alive = Arc::new(AtomicBool::new(true));
        let alive_bg = alive.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            alive_bg.store(false, Ordering::SeqCst);
        });

        let mut cmd = crate::config::system_command("ping");
        cmd.creation_flags(0x0800_0000)
            .args(["-n", "6", "127.0.0.1"]);
        let t0 = Instant::now();
        let completed = run_interruptible_command(
            &mut cmd,
            || alive.load(Ordering::SeqCst),
            Duration::from_millis(20),
        );
        let elapsed = t0.elapsed();
        let _ = stopper.join();

        assert!(!completed, "世代推进后慢子进程必须被强制打断并返回 false");
        assert!(
            elapsed < Duration::from_millis(1200),
            "打断慢释放子进程耗时过长 ({elapsed:?})，不得阻塞睡前 2s 硬窗口"
        );
    }
}
