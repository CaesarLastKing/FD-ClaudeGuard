//! 防火墙注册表规则记录的纯函数解析（自 mod.rs 迁出以压缩体积，逻辑零改动）。

use super::{FIREWALL_PROBE_RULE_NAME, FIREWALL_RULE_PREFIX, LEGACY_FIREWALL_RULE_NAME};

/// 纯函数：判断单条 Windows 防火墙注册表规则值（`v2.31|Action=...|Name=...|`）是否命中本工具活跃阻断规则
pub(crate) fn matches_guard_firewall_rule_record(rule_record: &str, wake_only: bool) -> bool {
    let mut active_is_false = false;
    let mut rule_name: Option<&str> = None;
    for part in rule_record.split('|') {
        if let Some(val) = part.strip_prefix("Active=") {
            if val.eq_ignore_ascii_case("FALSE") {
                active_is_false = true;
            }
        } else if let Some(val) = part.strip_prefix("Name=") {
            rule_name = Some(val);
        }
    }
    if active_is_false {
        return false;
    }
    let target = rule_name.unwrap_or(rule_record);
    if wake_only {
        target.contains("FDClaudeGuard_KillSwitch_WakeWindow")
            || target.contains("FDClaudeGuard_KillSwitch_WakePreBlock")
    } else {
        (target.contains(FIREWALL_RULE_PREFIX) && !target.contains(FIREWALL_PROBE_RULE_NAME))
            || target.contains(LEGACY_FIREWALL_RULE_NAME)
    }
}

/// 纯函数：将注册表 `REG_SZ` / `REG_EXPAND_SZ` 原始字节按 UTF-16LE 解码（`RegEnumValueW` 返回的就是 UTF-16LE，
/// 绝不能用 `from_utf8_lossy`，否则每个 ASCII 字符后夹 `\0`，规则名永远匹配不上）。严格按首个 UTF-16 NUL 截断，防止尾缓冲脏字节污染。
pub(crate) fn decode_reg_sz_utf16le(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words)
}
