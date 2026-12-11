//! 锁定节点唯一真源（`AppConfig.locked_node_for_ip`）对账引擎。
//!
//! 用户在 FD 内「切换锁定」写入的节点是 `Claude-Fixed` 的唯一权威选择：
//! - Clash Verge 重启 / 订阅刷新 / 外部手动切换导致 `Claude-Fixed` 偏离锁定节点时，自动切回锁定节点并提醒；
//! - 绝不把漂移后的节点反向写成新的锁定值，仅本工具主动切换（含一键修复换节点）或首次建立基线时才更新锁定值；
//! - 锁定节点已不在订阅或落入禁区时保留锁定值不覆盖，仅提醒用户重新选择。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager};

use crate::mihomo::is_blocked_node_name;

/// 本工具内显式主动切换的目标节点与时间戳（15 秒内视为合法切换，豁免 ND-02 偷换告警并允许锁定值跟随）
static LAST_INTENTIONAL_NODE_SWITCH: OnceLock<Mutex<Option<(String, Instant)>>> = OnceLock::new();

fn intentional_slot() -> &'static Mutex<Option<(String, Instant)>> {
    LAST_INTENTIONAL_NODE_SWITCH.get_or_init(|| Mutex::new(None))
}

/// 记录本工具主动把 `Claude-Fixed` 切到 `node_name`（切换前调用）
pub fn record_intentional_node_switch(node_name: &str) {
    if let Ok(mut guard) = intentional_slot().lock() {
        *guard = Some((node_name.to_string(), Instant::now()));
    }
}

pub fn is_recent_intentional_node_switch(node_name: &str) -> bool {
    if let Ok(guard) = intentional_slot().lock() {
        if let Some((ref target, ts)) = *guard {
            return target == node_name && ts.elapsed() <= Duration::from_secs(15);
        }
    }
    false
}

pub fn is_any_recent_intentional_node_switch() -> bool {
    if let Ok(guard) = intentional_slot().lock() {
        if let Some((_, ts)) = *guard {
            return ts.elapsed() <= Duration::from_secs(18);
        }
    }
    false
}

/// 锁定节点对账决策
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeLockDecision {
    /// 无需处理（已一致 / 深测临时切换中 / 当前节点为空或无效且无可恢复锁定）
    Keep,
    /// 本工具主动切换或首次建立基线：锁定值跟随当前节点
    AdoptCurrent,
    /// 外部漂移且锁定节点仍在订阅内可用：切回锁定节点
    RestoreLocked(String),
    /// 锁定节点已不在订阅或落入禁区：保留锁定值不覆盖，仅提醒用户重新选择
    LockedUnavailable(String),
}

fn is_adoptable_node(name: &str) -> bool {
    let n = name.trim();
    !n.is_empty()
        && !is_blocked_node_name(n)
        && !n.eq_ignore_ascii_case("DIRECT")
        && !n.eq_ignore_ascii_case("REJECT")
        && !n.eq_ignore_ascii_case("REJECT-DROP")
        && !n.eq_ignore_ascii_case("COMPATIBLE")
}

/// 纯函数：根据锁定值、`Claude-Fixed` 当前节点与组内候选，决定对账动作
pub fn decide_node_lock(
    locked: Option<&str>,
    current: &str,
    group_all: &[String],
    intentional_current: bool,
    deep_audit_running: bool,
) -> NodeLockDecision {
    let current = current.trim();
    if deep_audit_running || current.is_empty() {
        return NodeLockDecision::Keep;
    }
    let locked = locked.map(str::trim).filter(|s| !s.is_empty());
    if locked == Some(current) {
        return NodeLockDecision::Keep;
    }
    if intentional_current || locked.is_none() {
        return if is_adoptable_node(current) {
            NodeLockDecision::AdoptCurrent
        } else {
            NodeLockDecision::Keep
        };
    }
    let locked = locked.unwrap_or_default();
    if is_adoptable_node(locked) && group_all.iter().any(|n| n == locked) {
        NodeLockDecision::RestoreLocked(locked.to_string())
    } else {
        NodeLockDecision::LockedUnavailable(locked.to_string())
    }
}

/// 两次真实对账之间的最小间隔（防雷达每拍重复拉取节点表）
const RECONCILE_MIN_INTERVAL_MS: u64 = 8_000;
/// 预检闸门被占用时的快速重试间隔
const RECONCILE_BUSY_RETRY_MS: u64 = 2_000;

fn last_attempt_ms() -> &'static AtomicU64 {
    static LAST: OnceLock<AtomicU64> = OnceLock::new();
    LAST.get_or_init(|| AtomicU64::new(0))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 过滤出可采纳的合规非禁区候选节点列表
pub fn filter_adoptable_nodes(all: &[String]) -> Vec<String> {
    all.iter().filter(|n| is_adoptable_node(n)).cloned().collect()
}

/// 纯函数：在用户锁定节点与回退候选之间按优先级选出首个合规且（若提供候选表）在表中的节点
pub fn select_locked_or_fallback(
    saved_lock: Option<&str>,
    fallback: Option<&str>,
    allowed: Option<&[String]>,
) -> Option<String> {
    [saved_lock, fallback]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|n| is_adoptable_node(n) && allowed.map(|all| all.iter().any(|a| a == n)).unwrap_or(true))
        .map(str::to_string)
}

/// 读取持久化锁定节点并优先于回退节点返回合规目标（供热重载/重启恢复共用，防覆写用户锁定）
pub fn pick_locked_or_fallback_node(
    fallback: Option<&str>,
    allowed: Option<&[String]>,
) -> Option<String> {
    let saved_lock =
        crate::config::load_config(&crate::config::default_config_path()).locked_node_for_ip;
    select_locked_or_fallback(saved_lock.as_deref(), fallback, allowed)
}

/// 纯函数：判断当前守卫冻结/恢复态是否必须屏蔽后台节点对账，避免与熔断、事务锁、深度测速或唤醒窗并发冲突
pub fn is_reconcile_blocked_by_guard_state(
    deep_audit_running: bool,
    killswitch_active: bool,
    kill_hold_tx_locked: bool,
    wake_recovery_active: bool,
) -> bool {
    deep_audit_running || killswitch_active || kill_hold_tx_locked || wake_recovery_active
}

fn guard_blocks_reconcile(st: &crate::state::AppState) -> bool {
    let ks_active = st.killswitch.read().map(|k| k.active).unwrap_or(true);
    let tx_locked = st
        .kill_hold
        .read()
        .map(|h| h.is_active_at(Instant::now()))
        .unwrap_or(true);
    is_reconcile_blocked_by_guard_state(
        crate::mihomo::is_deep_audit_running(),
        ks_active,
        tx_locked,
        crate::killswitch::is_wake_recovery_active(),
    )
}

/// 当本工具刚通过单项修复或一键处理主动切换了合规节点时，在仍持有 preflight_gate 期间立即落盘锁定值，
/// 彻底消除 15s 主动切换豁免过期后被后台对账抢回旧故障节点的竞态。
pub fn commit_intentional_lock_if_recent(st: &crate::state::AppState, current_node: &str) {
    let cur = current_node.trim();
    if !is_adoptable_node(cur) || !is_recent_intentional_node_switch(cur) {
        return;
    }
    let already_same = st
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone())
        .as_deref()
        == Some(cur);
    if !already_same {
        adopt_current_as_lock(st, cur);
    }
}

/// 雷达每拍调用：`Claude-Fixed` 当前节点与锁定值不一致时（节流）派发后台对账任务；一致或处于冻结/恢复/深测态时零开销返回
pub fn maybe_spawn_reconcile(app: &AppHandle, current_node: &str) {
    let current = current_node.trim();
    if current.is_empty() {
        return;
    }
    let Some(state) = app.try_state::<crate::state::AppState>() else {
        return;
    };
    if guard_blocks_reconcile(&state) {
        return;
    }
    let locked = state
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone());
    // 尚无锁定值时由体检基线落盘流程负责首次建立，此处不介入
    let Some(locked) = locked else {
        return;
    };
    if locked.trim() == current {
        return;
    }
    let now = now_ms();
    if now.saturating_sub(last_attempt_ms().load(Ordering::SeqCst)) < RECONCILE_MIN_INTERVAL_MS {
        return;
    }
    last_attempt_ms().store(now, Ordering::SeqCst);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        reconcile_locked_node(&app).await;
    });
}

/// 上一次已提醒过的「锁定节点不可用」组合（锁定值, 当前节点），避免节流周期内重复刷日志与通知
fn last_unavailable_notice() -> &'static Mutex<Option<(String, String)>> {
    static LAST: OnceLock<Mutex<Option<(String, String)>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

async fn reconcile_locked_node(app: &AppHandle) {
    let Some(st) = app.try_state::<crate::state::AppState>() else {
        return;
    };
    // 与手动切节点 / 一键修复 / 体检共用预检闸门，杜绝与正在进行的主动切换互抢
    let Ok(_gate) = st.preflight_gate.try_lock() else {
        let retry_at = now_ms().saturating_sub(RECONCILE_MIN_INTERVAL_MS - RECONCILE_BUSY_RETRY_MS);
        last_attempt_ms().store(retry_at, Ordering::SeqCst);
        return;
    };
    if guard_blocks_reconcile(&st) {
        return;
    }
    let Some(ep) = crate::mihomo::discover_endpoint().await else {
        return;
    };
    let Ok(proxies) = crate::mihomo::fetch_proxies_raw(&ep).await else {
        return;
    };
    let Some(group) = crate::mihomo::extract_proxy_group(&proxies, "Claude-Fixed") else {
        return;
    };
    let locked = st
        .config
        .read()
        .ok()
        .and_then(|c| c.locked_node_for_ip.clone());
    let decision = decide_node_lock(
        locked.as_deref(),
        &group.now,
        &group.all,
        is_recent_intentional_node_switch(&group.now),
        crate::mihomo::is_deep_audit_running(),
    );
    match decision {
        NodeLockDecision::Keep => {}
        NodeLockDecision::AdoptCurrent => adopt_current_as_lock(&st, &group.now),
        NodeLockDecision::RestoreLocked(target) => {
            restore_locked_node(app, &st, &ep, &group.now, &target).await;
        }
        NodeLockDecision::LockedUnavailable(target) => {
            notify_locked_unavailable(app, &st, &group.now, &target);
        }
    }
}

fn adopt_current_as_lock(st: &crate::state::AppState, current: &str) {
    crate::mihomo::reset_node_drift_history(current);
    if let Ok(mut guard) = st.config.write() {
        guard.locked_node_for_ip = Some(current.to_string());
        guard.locked_landing_ip = None;
        let _ = crate::config::save_config(&st.config_path, &guard);
    }
    crate::logger::log_info(
        "node_lock",
        format!("本工具主动切换节点，锁定值已跟随更新为「{current}」"),
    );
}

async fn restore_locked_node(
    app: &AppHandle,
    st: &crate::state::AppState,
    ep: &crate::mihomo::MihomoEndpoint,
    drifted: &str,
    target: &str,
) {
    // sync_clash_selection_everywhere 内部先切 Claude-Fixed，失败即直接返回 Err（绝不误写 profiles.yaml、不掐连接、不弹假恢复通知）
    if let Err(err) = crate::preflight::sync_clash_selection_everywhere(ep, target).await {
        crate::logger::log_warn(
            "node_lock",
            format!("尝试将 Claude-Fixed 从「{drifted}」切回锁定节点「{target}」失败，已保留现场等待下次重试: {err}"),
        );
        return;
    }
    let closed =
        crate::killswitch::close_all_live_claude_connections_except_node_on(ep, Some(target)).await;
    if let Ok(mut slot) = last_unavailable_notice().lock() {
        *slot = None;
    }
    crate::logger::log_warn(
        "node_lock",
        format!(
            "Claude-Fixed 被外部改为「{drifted}」，已自动切回锁定节点「{target}」（掐断旧节点残留连接 {closed} 条）"
        ),
    );
    crate::dispatch_native_alert(
        app,
        st,
        "node_lock:restored",
        false,
        "已恢复你锁定的节点",
        &format!(
            "Claude-Fixed 被 Clash 重启/订阅更新/外部切换改成了「{drifted}」，已自动切回你锁定的「{target}」。如需更换节点，请在 FD「节点流量」页切换锁定。"
        ),
    );
}

fn notify_locked_unavailable(
    app: &AppHandle,
    st: &crate::state::AppState,
    current: &str,
    target: &str,
) {
    let pair = (target.to_string(), current.to_string());
    if let Ok(mut slot) = last_unavailable_notice().lock() {
        if slot.as_ref() == Some(&pair) {
            return;
        }
        *slot = Some(pair);
    }
    crate::logger::log_warn(
        "node_lock",
        format!("锁定节点「{target}」已不在当前订阅或被判为禁区，Claude-Fixed 当前为「{current}」，保留锁定值待用户重新选择"),
    );
    crate::dispatch_native_alert(
        app,
        st,
        "node_lock:unavailable",
        false,
        "锁定节点不可用",
        &format!(
            "你锁定的「{target}」已不在当前订阅中（或被判为禁区），当前使用「{current}」。请在 FD「节点流量」页重新选择并锁定节点。"
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    const US1: &str = "🇺🇸 UnitedStates 01";
    const US2: &str = "🇺🇸 UnitedStates 02";

    #[test]
    fn external_drift_restores_locked_node_instead_of_adopting() {
        // 实测复现：锁定 02，开机后 Clash 回落到 01，必须切回 02 而不是把锁定值改成 01
        let all = group(&[US1, US2]);
        assert_eq!(
            decide_node_lock(Some(US2), US1, &all, false, false),
            NodeLockDecision::RestoreLocked(US2.to_string())
        );
    }

    #[test]
    fn intentional_switch_inside_fd_updates_lock() {
        let all = group(&[US1, US2]);
        assert_eq!(
            decide_node_lock(Some(US2), US1, &all, true, false),
            NodeLockDecision::AdoptCurrent
        );
    }

    #[test]
    fn consistent_or_deep_audit_is_noop() {
        let all = group(&[US1, US2]);
        assert_eq!(decide_node_lock(Some(US2), US2, &all, false, false), NodeLockDecision::Keep);
        assert_eq!(decide_node_lock(Some(US2), US1, &all, false, true), NodeLockDecision::Keep);
        assert_eq!(decide_node_lock(Some(US2), "", &all, false, false), NodeLockDecision::Keep);
    }

    #[test]
    fn missing_or_blocked_lock_is_never_silently_overwritten() {
        let all = group(&[US1]);
        assert_eq!(
            decide_node_lock(Some(US2), US1, &all, false, false),
            NodeLockDecision::LockedUnavailable(US2.to_string())
        );
        let all_hk = group(&[US1, "🇭🇰香港1|流媒体AI"]);
        assert_eq!(
            decide_node_lock(Some("🇭🇰香港1|流媒体AI"), US1, &all_hk, false, false),
            NodeLockDecision::LockedUnavailable("🇭🇰香港1|流媒体AI".to_string())
        );
    }

    #[test]
    fn first_baseline_adopts_only_valid_nodes() {
        let all = group(&[US1, "DIRECT", "🇭🇰香港1|流媒体AI"]);
        assert_eq!(decide_node_lock(None, US1, &all, false, false), NodeLockDecision::AdoptCurrent);
        assert_eq!(decide_node_lock(None, "DIRECT", &all, false, false), NodeLockDecision::Keep);
        assert_eq!(
            decide_node_lock(None, "🇭🇰香港1|流媒体AI", &all, false, false),
            NodeLockDecision::Keep
        );
        // 主动切到禁区（强制忽略风险）也只保持现状，不会回切旧锁定值与用户抢节点
        assert_eq!(
            decide_node_lock(Some(US2), "🇭🇰香港1|流媒体AI", &all, true, false),
            NodeLockDecision::Keep
        );
    }

    #[test]
    fn drift_to_blocked_or_direct_restores_lock() {
        let all = group(&[US1, US2, "DIRECT"]);
        assert_eq!(
            decide_node_lock(Some(US2), "DIRECT", &all, false, false),
            NodeLockDecision::RestoreLocked(US2.to_string())
        );
    }

    #[test]
    fn intentional_slot_matches_only_target_node() {
        record_intentional_node_switch("node-lock-test-A");
        assert!(is_recent_intentional_node_switch("node-lock-test-A"));
        assert!(!is_recent_intentional_node_switch("node-lock-test-B"));
        assert!(is_any_recent_intentional_node_switch());
    }

    #[test]
    fn select_locked_or_fallback_prefers_valid_lock_and_rejects_direct_or_blocked() {
        let all = group(&[US1, US2, "DIRECT"]);
        assert_eq!(
            select_locked_or_fallback(Some(US2), Some(US1), Some(&all)).as_deref(),
            Some(US2)
        );
        assert_eq!(
            select_locked_or_fallback(Some("🇺🇸 Missing"), Some(US1), Some(&all)).as_deref(),
            Some(US1)
        );
        assert_eq!(
            select_locked_or_fallback(Some("DIRECT"), Some("🇭🇰香港1|流媒体AI"), Some(&all)),
            None
        );
    }

    #[test]
    fn guard_state_blocks_reconcile_during_freeze_or_recovery() {
        assert!(!is_reconcile_blocked_by_guard_state(false, false, false, false));
        assert!(is_reconcile_blocked_by_guard_state(true, false, false, false));
        assert!(is_reconcile_blocked_by_guard_state(false, true, false, false));
        assert!(is_reconcile_blocked_by_guard_state(false, false, true, false));
        assert!(is_reconcile_blocked_by_guard_state(false, false, false, true));
    }
}
