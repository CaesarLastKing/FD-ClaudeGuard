//! C6：防火墙熔断第 2 层写入结果拆分统计（区分 CIDR 规则与程序规则，杜绝仅写成功 CIDR 时宣称“已锁死出站”）。

/// 熔断第 2 层防火墙规则写入汇总
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FirewallApplySummary {
    pub cidr_attempted: bool,
    pub cidr_applied: bool,
    pub program_attempted: usize,
    pub program_applied: usize,
    pub program_failed: usize,
}

impl FirewallApplySummary {
    /// 记录 Anthropic CIDR 出站规则写入结果
    pub(crate) fn record_cidr(&mut self, applied: bool) {
        self.cidr_attempted = true;
        self.cidr_applied = applied;
    }

    /// 记录单条程序级出站阻断规则写入结果
    pub(crate) fn record_program(&mut self, applied: bool) {
        self.program_attempted += 1;
        if applied {
            self.program_applied += 1;
        } else {
            self.program_failed += 1;
        }
    }

    /// 实际成功写入的规则总数（CIDR + 程序规则）
    pub(crate) fn total_applied_count(&self) -> usize {
        self.program_applied + usize::from(self.cidr_applied)
    }

    /// 是否有任意一条防火墙规则实际落盘（用于标记 firewall_touched，保证撤回与退出清理零残留）
    pub(crate) fn any_rule_applied(&self) -> bool {
        self.cidr_applied || self.program_applied > 0
    }

    /// 是否达到“防火墙已完全锁死出站”标准：
    /// - 程序级规则至少成功 1 条且无部分失败；
    /// - 若尝试写入 CIDR 兜底规则，则 CIDR 也必须成功。
    pub(crate) fn is_fully_locked(&self) -> bool {
        self.program_applied > 0
            && self.program_failed == 0
            && (!self.cidr_attempted || self.cidr_applied)
    }

    /// 生成诚实的熔断原因摘要（程序规则为 0 或部分失败时绝不宣称完全锁死出站）
    pub(crate) fn format_final_reason(&self, reason: &str) -> String {
        if self.is_fully_locked() {
            return reason.to_string();
        }
        if !self.any_rule_applied() {
            return format!(
                "{reason}（提示：当前未获取到防火墙写入权限 fw=false，请以管理员身份运行；已先执行毫秒级强杀与掐流）"
            );
        }
        if self.program_attempted == 0 {
            return format!(
                "{reason}（提示：未找到 Claude 程序，仅写入 Anthropic IP 段兜底规则，未完全锁定出站；已执行强杀与掐流）"
            );
        }
        if self.program_applied == 0 {
            return format!(
                "{reason}（提示：仅写入 Anthropic IP 段兜底规则，Claude 程序出站规则写入失败 [program=0/{}]，未完全锁定出站；已执行强杀与掐流，请以管理员身份运行）",
                self.program_attempted
            );
        }
        format!(
            "{reason}（提示：防火墙仅部分写入 [cidr={}, program={}/{}]，未完全锁定出站；已执行强杀与掐流，请检查管理员权限）",
            self.cidr_applied, self.program_applied, self.program_attempted
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::{format_killswitch_alert_copy, format_killswitch_hud_message, KillSwitchState};

    #[test]
    fn c6_cidr_only_without_program_rules_never_claims_fully_locked() {
        let mut summary = FirewallApplySummary::default();
        summary.record_cidr(true);
        summary.record_program(false);
        summary.record_program(false);

        assert!(summary.any_rule_applied(), "CIDR 已落盘，必须标记 touched 以便撤回与清理");
        assert!(!summary.is_fully_locked(), "程序规则为 0 时绝不可宣称完全锁定出站");
        assert_eq!(summary.total_applied_count(), 1);

        let reason = summary.format_final_reason("代理断开");
        assert!(reason.contains("未完全锁定出站"));
        assert!(!reason.contains("已锁死出站"));

        let ks = KillSwitchState {
            active: true,
            firewall_applied: summary.is_fully_locked(),
            firewall_evidence_known: true,
            ..Default::default()
        };
        let hud = format_killswitch_hud_message(&ks, Some("代理断开"));
        let (title, body) = format_killswitch_alert_copy(&ks, "熔断", "代理断开");
        assert!(!hud.contains("已锁死出站"), "HUD 不可宣称锁死出站: {hud}");
        assert!(!body.contains("已锁死出站"), "通知不可宣称锁死出站: {body}");
        assert!(!title.contains("4 层"), "部分失败不可宣称 4 层完全热熔断: {title}");
    }

    #[test]
    fn c6_partial_program_failure_or_cidr_failure_not_fully_locked() {
        let mut partial_prog = FirewallApplySummary::default();
        partial_prog.record_cidr(true);
        partial_prog.record_program(true);
        partial_prog.record_program(false);
        assert!(partial_prog.any_rule_applied());
        assert!(!partial_prog.is_fully_locked());
        assert!(partial_prog.format_final_reason("测试").contains("部分写入"));

        let mut cidr_failed = FirewallApplySummary::default();
        cidr_failed.record_cidr(false);
        cidr_failed.record_program(true);
        assert!(cidr_failed.any_rule_applied());
        assert!(!cidr_failed.is_fully_locked());
        assert!(cidr_failed.format_final_reason("测试").contains("cidr=false"));
    }

    #[test]
    fn c6_all_cidr_and_program_rules_succeeded_is_fully_locked() {
        let mut ok = FirewallApplySummary::default();
        ok.record_cidr(true);
        ok.record_program(true);
        ok.record_program(true);

        assert!(ok.any_rule_applied());
        assert!(ok.is_fully_locked());
        assert_eq!(ok.total_applied_count(), 3);
        assert_eq!(ok.format_final_reason("代理失守"), "代理失守");
    }

    #[test]
    fn c6_zero_program_attempted_with_cidr_only_not_fully_locked() {
        let mut cidr_only = FirewallApplySummary::default();
        cidr_only.record_cidr(true);
        assert!(cidr_only.any_rule_applied());
        assert!(!cidr_only.is_fully_locked());
        let reason = cidr_only.format_final_reason("代理断开");
        assert!(reason.contains("未找到 Claude 程序") && reason.contains("未完全锁定出站"));
        assert!(!reason.contains("管理员"), "未找到程序时不得误导用户提权重试: {reason}");
    }
}
