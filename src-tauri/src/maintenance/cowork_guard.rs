//! F2：清理期间 CoworkVMService 停服与 RAII 自动恢复守卫
//!
//! 仅当本次清理确实由本工具停止了 `CoworkVMService` 时，在退出清理作用域（无论成功或中途报错返回）
//! 才恢复拉起该服务；若退出时熔断（永久阻断规则 / 唤醒预阻断 / 触发中）仍生效，绝不提前拉起。

use crate::logger;

/// 可注入依赖的泛型 RAII 守卫（便于无副作用单元测试，不触碰宿主机服务与防火墙）
pub(super) struct CoworkRestoreGuard<FCheckKs, FStart>
where
    FCheckKs: FnOnce() -> bool,
    FStart: FnOnce() -> bool,
{
    stopped_by_cleanup: bool,
    is_killswitch_active: Option<FCheckKs>,
    start_service: Option<FStart>,
}

impl<FCheckKs, FStart> CoworkRestoreGuard<FCheckKs, FStart>
where
    FCheckKs: FnOnce() -> bool,
    FStart: FnOnce() -> bool,
{
    /// 按注入原语构造守卫：先尝试停止服务，仅当本次确实停服成功时才在 Drop 时恢复
    pub(super) fn acquire_with<FStop>(
        stop_service: FStop,
        is_killswitch_active: FCheckKs,
        start_service: FStart,
    ) -> Self
    where
        FStop: FnOnce() -> bool,
    {
        let stopped_by_cleanup = stop_service();
        Self {
            stopped_by_cleanup,
            is_killswitch_active: Some(is_killswitch_active),
            start_service: Some(start_service),
        }
    }

    #[cfg(test)]
    pub(super) fn stopped_by_cleanup(&self) -> bool {
        self.stopped_by_cleanup
    }
}

impl<FCheckKs, FStart> Drop for CoworkRestoreGuard<FCheckKs, FStart>
where
    FCheckKs: FnOnce() -> bool,
    FStart: FnOnce() -> bool,
{
    fn drop(&mut self) {
        if !self.stopped_by_cleanup {
            return;
        }
        let ks_active = self
            .is_killswitch_active
            .take()
            .map(|f| f())
            .unwrap_or(true);
        if ks_active {
            logger::log_event(
                "WARN",
                "maintenance",
                "cowork_restore_deferred_killswitch",
                None,
                "清理结束但热熔断/唤醒预阻断仍处于生效态，暂不恢复拉起 CoworkVMService（待解除熔断后恢复）",
                None,
            );
            return;
        }
        let started = self.start_service.take().map(|f| f()).unwrap_or(false);
        if started {
            logger::log_event(
                "INFO",
                "maintenance",
                "cowork_restored_after_cleanup",
                None,
                "清理结束已自动恢复拉起 CoworkVMService 系统服务",
                None,
            );
        } else {
            logger::log_failure(
                "maintenance",
                "cowork_restore_after_cleanup_failed",
                "service_start_failed",
                None,
                "清理结束后恢复拉起 CoworkVMService 未成功（可能非提权或服务已被其他路径恢复）",
                None,
            );
        }
    }
}

pub(super) type DefaultCoworkRestoreGuard = CoworkRestoreGuard<fn() -> bool, fn() -> bool>;

/// 生产态快捷入口：在目录清理前尝试停止 CoworkVMService，并在退出清理函数时自动决定是否恢复
pub(super) fn acquire_for_cleanup() -> DefaultCoworkRestoreGuard {
    CoworkRestoreGuard::acquire_with(
        crate::process::stop_cowork_vm_service_if_elevated,
        is_any_killswitch_active,
        crate::process::start_cowork_vm_service_if_elevated,
    )
}

fn is_any_killswitch_active() -> bool {
    crate::killswitch::is_killswitch_triggering()
        || crate::killswitch::has_active_guard_firewall_rules()
        || crate::killswitch::has_active_wake_rules()
}
