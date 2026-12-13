//! 配置变更原子落盘事务（M-06）：
//! 1. 若含 `boot_start` 先同步开机自启计划任务；
//! 2. 持 `AppState.config` 写锁在最新配置副本上应用 patch 并直接执行原子落盘，成功后再替换内存值；
//! 3. 落盘失败保持内存原值不变（若已改过自启则反向回滚并记 `log_failure`），绝不触发窗口或广播副作用；
//! 4. 释放写锁后再执行窗口调整、快照与 `guard://config-changed` 广播。

use super::{save_config, AppConfig, AppConfigPatch};
use std::path::Path;
use std::sync::RwLock;

/// 提交配置补丁后的窗口与规则同步标志（均为 Copy，便于在释放写锁后安全执行副作用）
#[derive(Debug, Clone, Copy)]
pub struct ConfigPostCommitFlags {
    pub show_hud: Option<bool>,
    pub hud_pinned: Option<bool>,
    pub hud_folded: Option<bool>,
    pub hud_edge_docked: Option<bool>,
    pub need_sync_clash_rules: bool,
}

impl ConfigPostCommitFlags {
    pub fn from_patch(patch: &AppConfigPatch) -> Self {
        Self {
            show_hud: patch.show_hud,
            hud_pinned: patch.hud_pinned,
            hud_folded: patch.hud_folded,
            hud_edge_docked: patch.hud_edge_docked,
            need_sync_clash_rules: patch.allow_tun_route_exclude.is_some()
                || patch.lock_cf_and_stripe_to_claude.is_some(),
        }
    }
}

/// 可注入自启、写盘与解锁后副作用的核心配置事务提交函数（供单测离线故障注入与生产共用）
pub fn commit_config_patch_with_io<FAuto, FSave, FAfter>(
    config_lock: &RwLock<AppConfig>,
    patch: AppConfigPatch,
    patch_summary: &str,
    autostart_fn: FAuto,
    save_fn: FSave,
    after_unlocked_fn: FAfter,
) -> Result<AppConfig, String>
where
    FAuto: Fn(bool) -> Result<(), String>,
    FSave: FnOnce(&AppConfig) -> Result<(), String>,
    FAfter: FnOnce(&AppConfig),
{
    let updated = {
        let mut guard = config_lock.write().map_err(|_| {
            crate::logger::log_failure(
                "config",
                "config_lock_poisoned",
                "lock_error",
                None,
                "获取配置写锁失败",
                None,
            );
            "写入配置锁失败".to_string()
        })?;
        let prev_boot_start = guard.boot_start;
        // M-06：仅当目标值相对当前内存值发生实际翻转时才调用开机自启同步，避免同值重复提交误反向回滚
        let flipped_boot_start = patch.boot_start.filter(|&enable| enable != prev_boot_start);
        if let Some(enable) = flipped_boot_start {
            if let Err(err) = autostart_fn(enable) {
                crate::logger::log_failure(
                    "autostart",
                    "autostart_sync_failed",
                    "autostart_error",
                    None,
                    format!("同步 Windows 高权限开机自启计划任务失败: {err}"),
                    None,
                );
                return Err(err);
            }
        }
        let mut candidate = guard.clone();
        candidate.apply_patch(patch);
        if let Err(save_err) = save_fn(&candidate) {
            crate::logger::log_failure(
                "config",
                "config_save_failed",
                "io_error",
                None,
                format!("保存配置文件失败，已保持内存与界面旧值 ({patch_summary}): {save_err}"),
                None,
            );
            // M-06：自启回滚与正向变更、写盘处于同一 config_lock.write() 串行临界区内，
            // 防止先解锁后回滚被并发成功提交超车覆盖外部自启状态；回滚结束后随 guard 离开作用域释放写锁。
            if flipped_boot_start.is_some() {
                if let Err(rb_err) = autostart_fn(prev_boot_start) {
                    crate::logger::log_failure(
                        "autostart",
                        "autostart_rollback_failed",
                        "rollback_error",
                        None,
                        format!(
                            "配置写盘失败后回滚开机自启计划任务({prev_boot_start})失败: {rb_err}"
                        ),
                        None,
                    );
                } else {
                    crate::logger::log_event(
                        "WARN",
                        "autostart",
                        "autostart_rolled_back",
                        None,
                        format!("配置写盘失败，已回滚开机自启状态至 {prev_boot_start}"),
                        None,
                    );
                }
            }
            return Err(save_err);
        }
        *guard = candidate.clone();
        candidate
    };

    crate::logger::log_info("config", format!("配置已更新并持久化: {patch_summary}"));
    after_unlocked_fn(&updated);
    Ok(updated)
}

/// 在同一 `config_lock` 写锁临界区内合并去重截断 `acked_log_ids` 并执行原子写盘，
/// 与 `commit_config_patch_to_disk` 保持严格一致的锁序（`state.config` → `CONFIG_WRITE_LOCK`），
/// 彻底杜绝先解锁后异步落盘旧克隆覆盖新配置字段。
pub fn append_acked_log_ids_and_save_with<FSave>(
    config_lock: &RwLock<AppConfig>,
    ids: Vec<String>,
    save_fn: FSave,
) -> Result<(), String>
where
    FSave: FnOnce(&AppConfig) -> Result<(), String>,
{
    if ids.is_empty() {
        return Ok(());
    }
    let mut guard = config_lock.write().map_err(|_| {
        crate::logger::log_failure(
            "config",
            "config_lock_poisoned",
            "lock_error",
            None,
            "获取配置写锁失败（acked_log_ids）",
            None,
        );
        "写入配置锁失败".to_string()
    })?;
    let mut candidate = guard.clone();
    let mut changed = false;
    for id in ids {
        if !id.is_empty() && !candidate.acked_log_ids.iter().any(|x| x == &id) {
            candidate.acked_log_ids.push(id);
            changed = true;
        }
    }
    if !changed {
        return Ok(());
    }
    if candidate.acked_log_ids.len() > 500 {
        let drop_n = candidate.acked_log_ids.len() - 500;
        candidate.acked_log_ids.drain(0..drop_n);
    }
    if let Err(save_err) = save_fn(&candidate) {
        crate::logger::log_failure(
            "config",
            "ack_log_save_failed",
            "io_error",
            None,
            format!("保存已读日志 ID 失败，已保持内存旧值: {save_err}"),
            None,
        );
        return Err(save_err);
    }
    *guard = candidate;
    Ok(())
}

/// 生产入口：在阻塞线程持 `state.config` 写锁原子合并 `acked_log_ids` 并调用 `save_config`
pub fn append_acked_log_ids_and_save(
    config_lock: &RwLock<AppConfig>,
    config_path: &Path,
    ids: Vec<String>,
) -> Result<(), String> {
    append_acked_log_ids_and_save_with(config_lock, ids, |cfg| save_config(config_path, cfg))
}

/// 通用持锁局部更新并原子写盘原语（FIX-04）：
/// 1. 在 `config_lock.write()` 临界区内克隆当前最新配置并执行局部 `mutator(&mut candidate)`；
/// 2. `mutator` 返回 `(changed, out)`：若 `!changed` 则跳过写盘直接返回 `Ok((None, out))`；
/// 3. 若 `changed`，在同一写锁临界区内调用 `save_fn(&candidate)`（严格遵循 `state.config` → `CONFIG_WRITE_LOCK` 锁序）：
///    - 写盘成功才更新内存 `*guard = candidate.clone()` 并返回 `Ok((Some(candidate), out))`；
///    - 写盘失败保持内存原值不变、记录 `logger::log_failure` 并返回 `Err`。
pub fn mutate_config_and_save_with<T, FMut, FSave>(
    config_lock: &RwLock<AppConfig>,
    op_name: &str,
    mutator: FMut,
    save_fn: FSave,
) -> Result<(Option<AppConfig>, T), String>
where
    FMut: FnOnce(&mut AppConfig) -> (bool, T),
    FSave: FnOnce(&AppConfig) -> Result<(), String>,
{
    let mut guard = config_lock.write().map_err(|_| {
        crate::logger::log_failure(
            "config",
            "config_lock_poisoned",
            "lock_error",
            None,
            format!("获取配置写锁失败 ({op_name})"),
            None,
        );
        "写入配置锁失败".to_string()
    })?;
    let mut candidate = guard.clone();
    let (changed, out) = mutator(&mut candidate);
    if !changed {
        return Ok((None, out));
    }
    if let Err(save_err) = save_fn(&candidate) {
        crate::logger::log_failure(
            "config",
            "config_mutate_save_failed",
            "io_error",
            None,
            format!("保存配置失败，已保持内存原值 ({op_name}): {save_err}"),
            None,
        );
        return Err(save_err);
    }
    *guard = candidate.clone();
    Ok((Some(candidate), out))
}

/// 纯函数：对自定义域名双列表（`custom_claude_domains` / `custom_reject_domains`）执行单域名增删，
/// 返回 `(是否发生实际变更, 需要从 Clash 移除的旧规则行列表)`（FIX-04：避免跨 `.await` 整包覆盖其他并发字段）。
pub fn apply_custom_domain_mutation(
    claude_domains: &mut Vec<String>,
    reject_domains: &mut Vec<String>,
    norm: &str,
    act: &str,
) -> (bool, Vec<String>) {
    let prev_claude = claude_domains.clone();
    let prev_reject = reject_domains.clone();
    let had_claude = claude_domains.iter().any(|d| d == norm);
    let had_reject = reject_domains.iter().any(|d| d == norm);
    claude_domains.retain(|d| d != norm);
    reject_domains.retain(|d| d != norm);

    let mut removed_rules = Vec::new();
    match act {
        "claude_fixed" => {
            if had_reject {
                removed_rules.push(format!("DOMAIN-SUFFIX,{norm},REJECT"));
            }
            claude_domains.push(norm.to_string());
        }
        "reject" => {
            if had_claude {
                removed_rules.push(format!("DOMAIN-SUFFIX,{norm},Claude-Fixed"));
            }
            reject_domains.push(norm.to_string());
        }
        "remove" => {
            if had_claude {
                removed_rules.push(format!("DOMAIN-SUFFIX,{norm},Claude-Fixed"));
            }
            if had_reject {
                removed_rules.push(format!("DOMAIN-SUFFIX,{norm},REJECT"));
            }
        }
        _ => {}
    }
    let changed = *claude_domains != prev_claude || *reject_domains != prev_reject;
    (changed, removed_rules)
}

/// 生产入口：持 `state.config` 写锁执行局部字段更新并原子落盘至 `config_path`
pub fn mutate_config_and_save<T, FMut>(
    config_lock: &RwLock<AppConfig>,
    config_path: &Path,
    op_name: &str,
    mutator: FMut,
) -> Result<(Option<AppConfig>, T), String>
where
    FMut: FnOnce(&mut AppConfig) -> (bool, T),
{
    mutate_config_and_save_with(config_lock, op_name, mutator, |cfg| {
        save_config(config_path, cfg)
    })
}

/// 生产入口：使用真实 `save_config` 原子写盘，在释放 `config` 写锁后返回已提交的最新配置
pub fn commit_config_patch_to_disk<FAuto>(
    config_lock: &RwLock<AppConfig>,
    config_path: &Path,
    patch: AppConfigPatch,
    patch_summary: &str,
    autostart_fn: FAuto,
) -> Result<AppConfig, String>
where
    FAuto: Fn(bool) -> Result<(), String>,
{
    commit_config_patch_with_io(
        config_lock,
        patch,
        patch_summary,
        autostart_fn,
        |candidate| save_config(config_path, candidate),
        |_| {},
    )
}

#[cfg(test)]
#[path = "tx_tests.rs"]
mod tx_tests;
