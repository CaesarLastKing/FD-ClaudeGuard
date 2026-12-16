//! 实时连接 15 分钟短连接滚动历史（Ring Buffer）：
//! - 解决 CLI / Orca 对话短连接结束后 Mihomo `/connections` 瞬间归零导致“有进程但全部连接 0”的盲区；
//! - 仅保留最近 15 分钟内已结束的连接（上限 120 条），不干扰活跃未确认异常计数。

use super::ClaudeConn;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 短连接历史保留时长（15 分钟）
pub const RECENT_CONN_TTL_MS: i64 = 15 * 60 * 1000;
/// 历史记录最大容量（防高频短连接内存膨胀）
pub const MAX_RECENT_ENDED_CONNS: usize = 120;
/// 采集空窗阈值（15 秒）：正常采集为 1s 周期，超过 15s 未观测说明经历采集空窗或系统休眠
pub const COLLECTION_GAP_THRESHOLD_MS: i64 = 15_000;

#[derive(Debug, Default)]
pub struct RecentConnHistory {
    /// 上一拍观察到的活跃连接表（conn_id -> (最新快照, 最后一次存活观测时间戳)）
    last_live: HashMap<String, (ClaudeConn, i64)>,
    /// 已结束但仍在 15 分钟窗口内的短连接（conn_id -> 冻结快照）
    ended: HashMap<String, ClaudeConn>,
}

impl RecentConnHistory {
    /// 喂入新一拍活跃连接，将刚消失的连接冻结为结束快照并清理超时条目：
    /// - 正常连续采样（`now_ms - last_seen_ms <= 15s`）：以 `now_ms` 作为 `ended_at_ms`；
    /// - 经历采集空窗/休眠（`now_ms - last_seen_ms > 15s`）：以 `last_seen_ms` 作为 `ended_at_ms`，
    ///   并交由 `prune(now_ms)` 自动淘汰超出 15m TTL 的陈旧连接，防止旧连接伪装成“刚刚结束”复活。
    pub fn observe_live(&mut self, live_conns: &[ClaudeConn], now_ms: i64) {
        let mut live_ids: HashSet<&str> = HashSet::with_capacity(live_conns.len());
        for c in live_conns {
            if c.id.is_empty() {
                continue;
            }
            live_ids.insert(c.id.as_str());
            self.ended.remove(&c.id);
            let mut active = c.clone();
            active.ended_at_ms = None;
            self.last_live.insert(c.id.clone(), (active, now_ms));
        }

        let disappeared: Vec<String> = self
            .last_live
            .keys()
            .filter(|id| !live_ids.contains(id.as_str()))
            .cloned()
            .collect();
        for id in disappeared {
            if let Some((mut finished, last_seen_ms)) = self.last_live.remove(&id) {
                let ended_ms = if now_ms > last_seen_ms
                    && now_ms.saturating_sub(last_seen_ms) > COLLECTION_GAP_THRESHOLD_MS
                {
                    last_seen_ms
                } else {
                    now_ms
                };
                finished.ended_at_ms = Some(ended_ms);
                self.ended.insert(id, finished);
            }
        }

        self.prune(now_ms);
    }

    fn prune(&mut self, now_ms: i64) {
        self.ended.retain(|_, c| {
            c.ended_at_ms.is_some_and(|ts| {
                now_ms >= ts
                    && crate::config::elapsed_ms_checked(ts, now_ms)
                        .is_some_and(|ms| ms <= RECENT_CONN_TTL_MS as u64)
            })
        });
        if self.ended.len() > MAX_RECENT_ENDED_CONNS {
            let mut items: Vec<(String, i64)> = self
                .ended
                .iter()
                .map(|(k, c)| (k.clone(), c.ended_at_ms.unwrap_or(0)))
                .collect();
            items.sort_by_key(|item| std::cmp::Reverse(item.1));
            for (drop_id, _) in items.into_iter().skip(MAX_RECENT_ENDED_CONNS) {
                self.ended.remove(&drop_id);
            }
        }
    }

    /// 合并返回「当前活跃连接 + 最近 15 分钟已结束短连接（按结束时间倒序）」
    pub fn merge_with_live(
        &mut self,
        live_conns: Vec<ClaudeConn>,
        acked_ids: &HashSet<String>,
        now_ms: i64,
    ) -> Vec<ClaudeConn> {
        self.observe_live(&live_conns, now_ms);
        let mut out = Vec::with_capacity(live_conns.len() + self.ended.len());
        for mut c in live_conns {
            c.ended_at_ms = None;
            if acked_ids.contains(&c.id) {
                c.acked = true;
            }
            out.push(c);
        }
        let mut ended_list: Vec<ClaudeConn> = self.ended.values().cloned().collect();
        ended_list.sort_by_key(|c| std::cmp::Reverse(c.ended_at_ms.unwrap_or(0)));
        for mut c in ended_list {
            if acked_ids.contains(&c.id) {
                c.acked = true;
            }
            out.push(c);
        }
        out
    }
}

static GLOBAL_HISTORY: OnceLock<Mutex<RecentConnHistory>> = OnceLock::new();

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 供 1s 后台雷达静默喂入活跃连接，确保即便用户未打开流量页也能留痕最近 15 分钟短连接
pub fn record_live_snapshot(live_conns: &[ClaudeConn]) {
    let lock = GLOBAL_HISTORY.get_or_init(|| Mutex::new(RecentConnHistory::default()));
    if let Ok(mut guard) = lock.lock() {
        guard.observe_live(live_conns, now_epoch_ms());
    }
}

/// 供前端流量页拉取「活跃连接 + 15 分钟已结束短连接」合并列表
pub fn merge_live_with_recent_history(
    live_conns: Vec<ClaudeConn>,
    acked_ids: &HashSet<String>,
) -> Vec<ClaudeConn> {
    let lock = GLOBAL_HISTORY.get_or_init(|| Mutex::new(RecentConnHistory::default()));
    match lock.lock() {
        Ok(mut guard) => guard.merge_with_live(live_conns, acked_ids, now_epoch_ms()),
        Err(_) => live_conns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_conn(id: &str, host: &str) -> ClaudeConn {
        ClaudeConn {
            id: id.into(),
            anomaly: false,
            process: "claude.exe".into(),
            host: host.into(),
            rule: "DomainSuffix".into(),
            chain: "Claude-Fixed → US-02".into(),
            action: "正常放行".into(),
            time: "11:00:00".into(),
            started_at_ms: Some(1_000_000),
            bytes_label: "12 KB".into(),
            total_bytes: 12_288,
            domain_category: "core_api".into(),
            domain_kind: "core".into(),
            purpose_label: "核心 API".into(),
            purpose_detail: "Claude API".into(),
            is_unlisted_domain: false,
            client_surface: "orca".into(),
            client_surface_label: "Orca CLI".into(),
            ended_at_ms: None,
            acked: false,
            severe_leak: false,
            ai_platform: "claude".into(),
        }
    }

    #[test]
    fn retains_ended_short_connections_for_15_minutes_and_prunes_expired() {
        let mut hist = RecentConnHistory::default();
        let acked = HashSet::new();
        let t0 = 10_000_000;

        // 第 1 拍：c1 活跃
        let m1 = hist.merge_with_live(vec![mk_conn("c1", "api.anthropic.com:443")], &acked, t0);
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].ended_at_ms, None);

        // 第 2 拍（+5s）：c1 已断开，实时表为空，但合并视图保留 c1 并标 ended_at_ms
        let m2 = hist.merge_with_live(vec![], &acked, t0 + 5_000);
        assert_eq!(m2.len(), 1);
        assert_eq!(m2[0].id, "c1");
        assert_eq!(m2[0].ended_at_ms, Some(t0 + 5_000));

        // 第 3 拍（+16 分钟）：超过 15m TTL 自动淘汰
        let m3 = hist.merge_with_live(vec![], &acked, t0 + 5_000 + RECENT_CONN_TTL_MS + 1);
        assert!(m3.is_empty());
    }

    #[test]
    fn clock_rollback_prunes_future_ended_connections_immediately() {
        let mut hist = RecentConnHistory::default();
        let acked = HashSet::new();
        let t0 = 50_000_000;

        // c1 活跃后在 t0 + 5s 结束
        let _ = hist.merge_with_live(vec![mk_conn("c1", "api.anthropic.com:443")], &acked, t0);
        let m_ended = hist.merge_with_live(vec![], &acked, t0 + 5_000);
        assert_eq!(m_ended.len(), 1);

        // 负例：系统时钟回拨 1 分钟（now_ms < ended_at_ms），必须立即淘汰而非因负差值永久滞留
        let m_minor_rollback = hist.merge_with_live(vec![], &acked, t0 + 5_000 - 60_000);
        assert!(m_minor_rollback.is_empty(), "轻微时钟回拨后未来时间戳条目必须立即淘汰");

        // 再次构造大幅回拨（回拨 1 小时）同样立即淘汰
        let _ = hist.merge_with_live(vec![mk_conn("c2", "api.anthropic.com:443")], &acked, t0);
        let _ = hist.merge_with_live(vec![], &acked, t0 + 5_000);
        let m_major_rollback = hist.merge_with_live(vec![], &acked, t0 - 3_600_000);
        assert!(m_major_rollback.is_empty(), "大幅时钟回拨后未来时间戳条目必须立即淘汰");
    }

    #[test]
    fn collection_gap_over_ttl_prunes_stale_connection_instead_of_resurrecting() {
        let mut hist = RecentConnHistory::default();
        let acked = HashSet::new();
        let t0 = 10_000_000;

        // t0 观测到活跃连接 c_old
        let m1 = hist.merge_with_live(vec![mk_conn("c_old", "api.anthropic.com:443")], &acked, t0);
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].ended_at_ms, None);

        // 经历 1 小时采集空窗（至 13_600_000 ms）首次返回空表：ended_at_ms 按 last_seen_ms=t0 结算并被 prune 淘汰
        let m2 = hist.merge_with_live(vec![], &acked, 13_600_000);
        assert!(
            m2.is_empty(),
            "1 小时采集空窗前的陈旧连接必须直接淘汰，绝不可伪装成刚刚结束复活"
        );
    }

    #[test]
    fn short_collection_gap_records_last_seen_ms_as_ended_at() {
        let mut hist = RecentConnHistory::default();
        let acked = HashSet::new();
        let t0 = 10_000_000;

        let _ = hist.merge_with_live(vec![mk_conn("c_gap", "api.anthropic.com:443")], &acked, t0);

        // 经历 20s 采集空窗（> 15s 阈值且 <= 15m TTL）：保留该连接，但结束时间锚定为最后观测时间 t0
        let m2 = hist.merge_with_live(vec![], &acked, t0 + 20_000);
        assert_eq!(m2.len(), 1);
        assert_eq!(m2[0].id, "c_gap");
        assert_eq!(m2[0].ended_at_ms, Some(t0));
    }
}
