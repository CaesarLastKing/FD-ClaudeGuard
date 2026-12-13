use std::time::{Duration, Instant};

const PROCESS_COUNT_SUMMARY_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcessCountChurnSummary {
    pub start_count: u32,
    pub end_count: u32,
    pub min_count: u32,
    pub max_count: u32,
    pub changes: u32,
}

/// 进程数非零波动（N <-> M）分钟级聚合器：0<->N 启停仍实时记录，运行期子进程生灭每 60s 最多汇总 1 条
#[derive(Debug, Default)]
pub(crate) struct ProcessCountChurnAggregator {
    window_started_at: Option<Instant>,
    start_count: u32,
    end_count: u32,
    min_count: u32,
    max_count: u32,
    changes: u32,
}

impl ProcessCountChurnAggregator {
    pub fn reset(&mut self) {
        self.window_started_at = None;
        self.changes = 0;
    }

    pub fn record_nonzero_change(
        &mut self,
        prev: u32,
        now_count: u32,
        now: Instant,
    ) -> Option<ProcessCountChurnSummary> {
        if self.window_started_at.is_none() {
            self.window_started_at = Some(now);
            self.start_count = prev;
            self.end_count = now_count;
            self.min_count = prev.min(now_count);
            self.max_count = prev.max(now_count);
            self.changes = 1;
            return None;
        }
        self.end_count = now_count;
        self.min_count = self.min_count.min(now_count);
        self.max_count = self.max_count.max(now_count);
        self.changes = self.changes.saturating_add(1);
        self.flush_if_due(now)
    }

    /// 立即冲刷当前未满 60s 窗口的挂起波动汇总（用于进程数 `N -> 0` 归零前不丢最后一段抖动统计）
    pub fn flush_now(&mut self) -> Option<ProcessCountChurnSummary> {
        if self.changes == 0 || self.window_started_at.is_none() {
            self.reset();
            return None;
        }
        let summary = ProcessCountChurnSummary {
            start_count: self.start_count,
            end_count: self.end_count,
            min_count: self.min_count,
            max_count: self.max_count,
            changes: self.changes,
        };
        self.reset();
        Some(summary)
    }

    pub fn flush_if_due(&mut self, now: Instant) -> Option<ProcessCountChurnSummary> {
        let started = self.window_started_at?;
        if self.changes == 0 || now.saturating_duration_since(started) < PROCESS_COUNT_SUMMARY_WINDOW
        {
            return None;
        }
        self.flush_now()
    }
}

/// 将进程数波动日志按「0<->N 立即落盘、N<->M 分钟汇总」写入结构化日志
pub(crate) fn log_process_count_churn_summary(summary: ProcessCountChurnSummary) {
    crate::logger::log_event(
        "INFO",
        "radar",
        "process_count_changed",
        None,
        format!(
            "Claude 进程数分钟汇总: {} -> {}（60s 内波动 {} 次，范围 {}..={}）",
            summary.start_count,
            summary.end_count,
            summary.changes,
            summary.min_count,
            summary.max_count
        ),
        Some(serde_json::json!({
            "aggregated": true,
            "prev": summary.start_count,
            "now": summary.end_count,
            "changes": summary.changes,
            "min": summary.min_count,
            "max": summary.max_count,
        })),
    );
}

/// 记录一次进程数变更（0<->N 启停立即落盘，非零波动合并到分钟汇总）
pub(crate) fn record_and_log_process_count_change(
    churn_agg: &mut ProcessCountChurnAggregator,
    last_count: u32,
    count: u32,
    now_ts: Instant,
) {
    if last_count == 0 || count == 0 {
        // R-P2-4：N -> 0 归零前先冲刷未满 60s 的挂起抖动汇总，避免丢失最后一段子进程波动统计
        if count == 0 {
            if let Some(summary) = churn_agg.flush_now() {
                log_process_count_churn_summary(summary);
            }
        } else {
            churn_agg.reset();
        }
        crate::logger::log_event(
            "INFO",
            "radar",
            "process_count_changed",
            None,
            format!("Claude 进程数量变化: {last_count} -> {count}"),
            Some(serde_json::json!({ "prev": last_count, "now": count })),
        );
    } else if let Some(summary) = churn_agg.record_nonzero_change(last_count, count, now_ts) {
        log_process_count_churn_summary(summary);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_count_churn_aggregator_batches_nonzero_fluctuations_per_minute() {
        let base = Instant::now();
        let mut agg = ProcessCountChurnAggregator::default();

        assert!(agg.record_nonzero_change(12, 13, base).is_none());
        assert!(agg
            .record_nonzero_change(13, 11, base + Duration::from_secs(15))
            .is_none());
        assert!(agg.flush_if_due(base + Duration::from_secs(59)).is_none());

        let summary = agg
            .flush_if_due(base + Duration::from_secs(60))
            .expect("满 60s 应输出分钟汇总");
        assert_eq!(summary.start_count, 12);
        assert_eq!(summary.end_count, 11);
        assert_eq!(summary.min_count, 11);
        assert_eq!(summary.max_count, 13);
        assert_eq!(summary.changes, 2);
        assert!(agg.flush_if_due(base + Duration::from_secs(120)).is_none());
    }

    #[test]
    fn process_count_churn_flushes_pending_summary_before_zero_reset() {
        let base = Instant::now();
        let mut agg = ProcessCountChurnAggregator::default();
        assert!(agg.record_nonzero_change(4, 6, base).is_none());
        assert!(agg
            .record_nonzero_change(6, 5, base + Duration::from_secs(10))
            .is_none());
        // 未满 60s 但即将 N -> 0 归零：flush_now 必须吐出汇总并重置
        let flushed = agg.flush_now().expect("归零前应先冲刷挂起抖动汇总");
        assert_eq!(flushed.start_count, 4);
        assert_eq!(flushed.end_count, 5);
        assert_eq!(flushed.min_count, 4);
        assert_eq!(flushed.max_count, 6);
        assert_eq!(flushed.changes, 2);
        assert!(agg.flush_now().is_none(), "冲刷后应已重置，不重复输出");
    }
}
