//! 熔断 / 引擎子系统的失败可观测性小工具（AGENTS.md 第 5 节）。
//!
//! 只做「留痕」，不改变调用方控制流；同一 `module|event|reason|scope` 60 秒内至多落盘一次，
//! 窗口内被抑制的次数在下一次落盘时随 meta 的 `suppressed` 带出。
//! 日志经 `logger` 统一脱敏；调用方不得拼接 Token / 邮箱 / 订阅 URL。

use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const THROTTLE_WINDOW: Duration = Duration::from_secs(60);
/// 键空间上限（超限整体清空，防止无界增长）
const MAX_KEYS: usize = 128;

type ThrottleMap = HashMap<String, (Instant, u32)>;

fn throttle_map() -> &'static Mutex<ThrottleMap> {
    static MAP: OnceLock<Mutex<ThrottleMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 纯函数核心：`Some(已抑制次数)` 表示本次应落盘，`None` 表示静默并累加抑制计数。
pub(crate) fn throttle_check(
    map: &mut ThrottleMap,
    key: &str,
    now: Instant,
    window: Duration,
) -> Option<u32> {
    if let Some((last, suppressed)) = map.get_mut(key) {
        if now.saturating_duration_since(*last) < window {
            *suppressed = suppressed.saturating_add(1);
            return None;
        }
        let prev = *suppressed;
        *last = now;
        *suppressed = 0;
        return Some(prev);
    }
    if map.len() >= MAX_KEYS {
        map.clear();
    }
    map.insert(key.to_string(), (now, 0));
    Some(0)
}

fn acquire(key: &str) -> Option<u32> {
    // 锁中毒时放行（宁可多记一条也不丢失败证据）
    match throttle_map().lock() {
        Ok(mut g) => throttle_check(&mut g, key, Instant::now(), THROTTLE_WINDOW),
        Err(_) => Some(0),
    }
}

fn with_suppressed(suppressed: u32, meta: Option<Value>) -> Option<Value> {
    if suppressed == 0 {
        return meta;
    }
    let mut m = meta.unwrap_or_else(|| json!({}));
    if let Some(o) = m.as_object_mut() {
        o.insert("suppressed".into(), json!(suppressed));
    }
    Some(m)
}

/// 节流版失败日志（`scope` 参与节流键，如规则名/通道名）。
pub(crate) fn failure(
    module: &str,
    event: &str,
    reason: &str,
    scope: &str,
    duration_ms: Option<u64>,
    message: impl AsRef<str>,
) {
    if let Some(s) = acquire(&format!("{module}|{event}|{reason}|{scope}")) {
        crate::logger::log_failure(module, event, reason, duration_ms, message, with_suppressed(s, None));
    }
}

/// 节流版吞错日志（`.ok()` / `let _ =` 前的真实失败）。
pub(crate) fn swallow(module: &str, event: &str, reason: &str, err: &dyn Display) {
    failure(module, event, reason, "", None, err.to_string());
}

/// 节流版 INFO/WARN 状态日志（判定依据 / 步骤结论）。`scope` 参与节流键。
pub(crate) fn note(
    level: &str,
    module: &str,
    event: &str,
    scope: &str,
    duration_ms: Option<u64>,
    message: impl AsRef<str>,
    meta: Option<Value>,
) {
    if let Some(s) = acquire(&format!("{module}|{event}|{scope}")) {
        crate::logger::log_event(level, module, event, duration_ms, message, with_suppressed(s, meta));
    }
}

/// 按错误文本归类原因码（timeout / permission / io_error）。
pub(crate) fn classify(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") || msg.contains("超时") {
        "timeout"
    } else if lower.contains("access is denied")
        || lower.contains("permission denied")
        || msg.contains("拒绝访问")
    {
        "permission"
    } else {
        "io_error"
    }
}

/// 熔断入口：记录触发原因与各因子（原因文本、是否带清遥测/强杀、是否提权）。同原因 60 秒节流。
pub(crate) fn trigger_begin(reason: &str, anti_upload_flush: bool, elevated: bool) {
    note(
        "WARN",
        "killswitch",
        "killswitch_trigger_begin",
        reason,
        None,
        format!("熔断触发判定通过，开始执行 4 层动作: {reason}"),
        Some(json!({ "antiUploadFlush": anti_upload_flush, "elevated": elevated })),
    );
}

/// 第 1 层（Win32 急杀 + 停 Cowork 服务）结果。
pub(crate) fn layer1_done(before: u32, after: u32, cowork_stopped: bool, took_ms: u64) {
    note(
        "INFO",
        "killswitch",
        "killswitch_layer1_kill",
        "",
        Some(took_ms),
        format!("第1层急杀完成: before={before} after={after} cowork_stopped={cowork_stopped}"),
        Some(json!({ "before": before, "after": after, "coworkStopped": cowork_stopped })),
    );
}

/// 并发任务 join 失败（panic / 取消）：回退值保持原行为，但留下证据。
pub(crate) fn join_failed(module: &str, event: &str, err: &dyn Display) {
    swallow(module, event, "join_error", err);
}

/// 第 2 层（掐连接 + 防火墙并行）结果。
pub(crate) fn layer2_done(closed: usize, fw_applied: bool, rules: usize, took_ms: u64) {
    let level = if fw_applied { "INFO" } else { "WARN" };
    note(
        level,
        "killswitch",
        "killswitch_layer2_net",
        "",
        Some(took_ms),
        format!("第2层断网完成: closed_conns={closed} fw_applied={fw_applied} rules={rules}"),
        Some(json!({ "closedConnections": closed, "firewallApplied": fw_applied, "rules": rules })),
    );
}

/// 第 3 层（复查补刀）结果。
pub(crate) fn layer3_done(killed: u32, cleared: u64, took_ms: u64) {
    note(
        "INFO",
        "killswitch",
        "killswitch_layer3_sweep",
        "",
        Some(took_ms),
        format!("第3层复查完成: killed={killed} cleared_bytes={cleared}"),
        Some(json!({ "killed": killed, "telemetryClearedBytes": cleared })),
    );
}

/// 防火墙规则写入失败（netsh 非零退出 / 调用失败 / 提权清理失败），不吞。
pub(crate) fn fw_failure(event: &str, rule: &str, reason: &str, message: impl AsRef<str>) {
    failure("killswitch", event, reason, rule, None, message);
}

/// 熔断已执行但没有任何防火墙规则写入成功（fw=false）：非提权通常是根因，提权下则为规则写入/目标解析失败。
pub(crate) fn fw_not_applied(elevated: bool) {
    let reason = if elevated { "rule_write_failed" } else { "permission" };
    failure("killswitch", "firewall_not_applied", reason, "", None, format!("熔断后未写入任何防火墙规则 elevated={elevated}"));
}

/// 唤醒预阻断规则写入结果：世代被新一轮取代（gen_superseded）与真实写入失败分开记录。
pub(crate) fn wake_preblock_applied(gen: u64, targets: usize, res: (bool, bool), superseded: bool, fast: bool, took_ms: u64) {
    let (any_ok, all_ok) = res;
    let (level, state) = match (any_ok, all_ok, superseded) {
        (_, true, _) => ("INFO", "all_applied"),
        (true, false, _) => ("WARN", "partial"),
        (false, false, true) => ("INFO", "gen_superseded"),
        (false, false, false) => ("WARN", "none_applied"),
    };
    note(
        level,
        "killswitch",
        "wake_preblock_applied",
        state,
        Some(took_ms),
        format!("唤醒预阻断写入 state={state} gen={gen} targets={targets} fast={fast}"),
        Some(json!({ "gen": gen, "targets": targets, "anyOk": any_ok, "allOk": all_ok, "superseded": superseded, "fastNoPs": fast })),
    );
}

/// `netsh advfirewall firewall show rule name=all`：成功返回解码文本；拉起失败 / 非零退出记 `event` 并返回 None。
#[cfg(windows)]
pub(crate) fn netsh_show_all_rules(event: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let t0 = Instant::now();
    let out = crate::config::system_command("netsh")
        .creation_flags(0x0800_0000)
        .args(["advfirewall", "firewall", "show", "rule", "name=all"])
        .output();
    let ms = Some(t0.elapsed().as_millis() as u64);
    match out {
        Ok(o) if o.status.success() => Some(crate::startup_audit::decode_windows_cmd_output(&o.stdout)),
        Ok(o) => {
            failure("killswitch", event, "nonzero_exit", "", ms, format!("netsh show rule exit={:?}", o.status.code()));
            None
        }
        Err(e) => {
            failure("killswitch", event, "spawn_failed", "", ms, format!("netsh 拉起失败: {e}"));
            None
        }
    }
}

/// UAC 提权清理失败（被拒绝 / 超时 / 脚本失败）：带原因码与耗时。
pub(crate) fn cleanup_failed(event: &str, err: &str, took_ms: u64) {
    failure("killswitch", event, classify(err), "", Some(took_ms), err);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_allows_first_then_suppresses_then_reports_count() {
        let mut m = ThrottleMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        assert_eq!(throttle_check(&mut m, "k", t0, w), Some(0));
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(1), w), None);
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(2), w), None);
        assert_eq!(throttle_check(&mut m, "k", t0 + Duration::from_secs(61), w), Some(2));
        assert_eq!(throttle_check(&mut m, "other", t0, w), Some(0));
    }

    #[test]
    fn classify_maps_common_errors() {
        assert_eq!(classify("operation timed out"), "timeout");
        assert_eq!(classify("Access is denied."), "permission");
        assert_eq!(classify("拒绝访问"), "permission");
        assert_eq!(classify("boom"), "io_error");
    }

    #[test]
    fn with_suppressed_only_adds_when_positive() {
        assert!(with_suppressed(0, None).is_none());
        let v = with_suppressed(3, Some(json!({"a":1}))).unwrap();
        assert_eq!(v["suppressed"], 3);
        assert_eq!(v["a"], 1);
    }
}
