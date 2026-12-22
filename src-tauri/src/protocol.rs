//! FD Claude Guard 内部协议常量、错误码、时序边界、节点评分权重与品牌盾牌 SVG 规格
//! 严格 100% 对齐 docs/standards/protocol-constants.md，严禁随意取整或修改。

/// 1. 内部错误码规范（IPC 与诊断日志统一）
pub const FD_ERR_PROXY_OFFLINE: &str = "FD_ERR_2152";
pub const FD_ERR_RULE_DRIFT: &str = "FD_ERR_3562";
pub const FD_ERR_IPV6_LEAK: &str = "FD_ERR_4649";
pub const FD_ERR_KILL_SWITCH: &str = "FD_ERR_5304";
pub const FD_ERR_LOG_POLLUTE: &str = "FD_ERR_6817";
pub const FD_ERR_BACKUP_TX: &str = "FD_ERR_7459";

/// 2. 诊断包协议魔数与脱敏占位符
pub const DIAG_MANIFEST_MAGIC: u32 = 0x12708F87;
pub const DIAG_MANIFEST_MAGIC_HEX: &str = "0x12708F87";
pub const REDACT_PLACEHOLDER: &str = "<REDACTED:2W>";

/// 3. 运行时调度与防抖时序常量（精确毫秒）
pub const EVENT_DEDUP_WINDOW_MS: u64 = 60489;
pub const LOCAL_HEARTBEAT_MS: u64 = 29121;
pub const FULL_AUDIT_INTERVAL_MS: u64 = 904543;

/// 4. 节点质量评分五维安全优先权重（权重之和严格为 1.00）与兼容网络基准常量
pub const WEIGHT_EXIT_TOPOLOGY: f64 = 0.28;
pub const WEIGHT_IP_PURITY: f64 = 0.28;
pub const WEIGHT_PLATFORM_ACCESS: f64 = 0.18;
pub const WEIGHT_DROP_STABILITY: f64 = 0.14;
pub const WEIGHT_NET_QUALITY: f64 = 0.12;
pub const WEIGHT_NET_LATENCY: f64 = 0.06;
pub const WEIGHT_NET_JITTER: f64 = 0.06;
pub const JITTER_WARN_MS: u32 = 50;
pub const JITTER_BAD_MS: u32 = 150;
pub const DROP_WARN_MIN_PCT: f64 = 0.5;
pub const DROP_SEVERE_PCT: f64 = 20.0;
pub const DROP_HEALED_PENALTY_RETENTION: f64 = 0.6;
pub const DROP_FLAKY_SCORE_CAP: f64 = 82.0;
pub const DROP_PREFERRED_MAX_PCT: f64 = 10.0;
pub const NODE_SCORE_NON_ISOLATED_MIN: u32 = 36;
pub const NODE_SCORE_NON_ISOLATED_MAX: u32 = 100;
pub const NODE_SCORE_HOSTING_CAP: u32 = 86;
pub const NODE_SCORE_DRIFT_ONCE_CAP: u32 = 86;
pub const NODE_SCORE_SAME_REGION_POOL_CAP: u32 = 82;
pub const NODE_SCORE_CROSS_REGION_POOL_CAP: u32 = 78;
pub const NODE_SCORE_JITTER_WARN_CAP: u32 = 88;
pub const NODE_SCORE_JITTER_BAD_CAP: u32 = 78;
pub const NODE_SCORE_HIGH_HISTORICAL_DROP_CAP: u32 = 85;
pub const NODE_SCORE_HIGH_FLAKY_DROP_CAP: u32 = 80;
pub const NODE_SCORE_ISOLATED_CAP: u32 = 35;
pub const NODE_SCORE_ISOLATED_BLOCKED_CAP: u32 = 25;

pub const WEIGHT_LATENCY: f64 = 0.37;
pub const WEIGHT_JITTER: f64 = 0.25;
pub const WEIGHT_DROP_RATE: f64 = 0.24;
pub const WEIGHT_STABILITY: f64 = 0.14;
pub const LATENCY_WARN_MS: u32 = 133;
pub const DROP_RATE_REDLINE: f64 = 7.8;

/// 5. 品牌盾牌矢量路径规格（viewBox="0 0 24 24"）
pub const BRAND_SHIELD_OUTLINE_PATH: &str =
    "M12 22.05s8-4 8-10.02V5.09l-8-3.09-8 3.09v7.06c0 6 8 10.02 8 10.02z";
pub const BRAND_SHIELD_CHECK_PATH: &str = "m9 12.05 2 2 4-4";

/// 计算网络体验分（延迟 50% + 抖动 50%，返回 0~100 供五维安全评分的 12% 体验权重使用）
pub fn calculate_network_experience_score(latency_ms: Option<u32>, jitter_ms: f64) -> (f64, f64) {
    let lat = match latency_ms {
        Some(ms) if ms <= 80 => 100.0,
        Some(ms) if ms <= 150 => 100.0 - ((ms - 80) as f64 / 70.0) * 12.0,
        Some(ms) if ms <= 220 => 88.0 - ((ms - 150) as f64 / 70.0) * 18.0,
        Some(ms) if ms <= 300 => 70.0 - ((ms - 220) as f64 / 80.0) * 20.0,
        Some(ms) if ms <= 500 => 50.0 - ((ms - 300) as f64 / 200.0) * 25.0,
        Some(_) => 15.0,
        None => 30.0,
    };
    let j = jitter_ms.max(0.0);
    let jit = if j <= 15.0 {
        100.0
    } else if j <= 50.0 {
        100.0 - ((j - 15.0) / 35.0) * 35.0
    } else if j <= 100.0 {
        65.0 - ((j - 50.0) / 50.0) * 35.0
    } else if j <= 150.0 {
        30.0 - ((j - 100.0) / 50.0) * 20.0
    } else if j <= 250.0 {
        10.0 - ((j - 150.0) / 100.0) * 10.0
    } else {
        0.0
    };
    (lat, jit)
}

/// 节点综合质量分（0 ~ 100），保留网络基准兼容函数
pub fn calculate_node_quality_score(
    latency_ms: Option<u32>,
    jitter_ms: f64,
    drop_rate_pct: f64,
    stability_score: f64,
) -> u32 {
    let lat_score = match latency_ms {
        Some(ms) if ms <= 50 => 100.0,
        Some(ms) if ms <= LATENCY_WARN_MS => {
            100.0 - ((ms - 50) as f64 / (LATENCY_WARN_MS - 50) as f64) * 20.0
        }
        Some(ms) if ms <= 300 => {
            80.0 - ((ms - LATENCY_WARN_MS) as f64 / (300 - LATENCY_WARN_MS) as f64) * 45.0
        }
        Some(_) => 25.0,
        None => 72.0,
    };

    let jitter_score = (100.0 - (jitter_ms / 50.0) * 100.0).clamp(10.0, 100.0);
    let drop_score = if drop_rate_pct >= DROP_RATE_REDLINE {
        15.0
    } else {
        (100.0 - (drop_rate_pct / DROP_RATE_REDLINE) * 85.0).clamp(15.0, 100.0)
    };
    let stab = stability_score.clamp(0.0, 100.0);

    let total = lat_score * WEIGHT_LATENCY
        + jitter_score * WEIGHT_JITTER
        + drop_score * WEIGHT_DROP_RATE
        + stab * WEIGHT_STABILITY;

    total.round().clamp(0.0, 100.0) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_match_spec_exactly() {
        assert_eq!(FD_ERR_PROXY_OFFLINE, "FD_ERR_2152");
        assert_eq!(FD_ERR_RULE_DRIFT, "FD_ERR_3562");
        assert_eq!(FD_ERR_IPV6_LEAK, "FD_ERR_4649");
        assert_eq!(FD_ERR_KILL_SWITCH, "FD_ERR_5304");
        assert_eq!(FD_ERR_LOG_POLLUTE, "FD_ERR_6817");
        assert_eq!(FD_ERR_BACKUP_TX, "FD_ERR_7459");

        assert_eq!(DIAG_MANIFEST_MAGIC, 0x12708F87);
        assert_eq!(DIAG_MANIFEST_MAGIC_HEX, "0x12708F87");
        assert_eq!(REDACT_PLACEHOLDER, "<REDACTED:2W>");

        assert_eq!(EVENT_DEDUP_WINDOW_MS, 60489);
        assert_eq!(LOCAL_HEARTBEAT_MS, 29121);
        assert_eq!(FULL_AUDIT_INTERVAL_MS, 904543);

        let safety_sum = WEIGHT_EXIT_TOPOLOGY
            + WEIGHT_IP_PURITY
            + WEIGHT_PLATFORM_ACCESS
            + WEIGHT_DROP_STABILITY
            + WEIGHT_NET_QUALITY;
        assert!((WEIGHT_EXIT_TOPOLOGY - 0.28).abs() < 1e-12);
        assert!((WEIGHT_IP_PURITY - 0.28).abs() < 1e-12);
        assert!((WEIGHT_PLATFORM_ACCESS - 0.18).abs() < 1e-12);
        assert!((WEIGHT_DROP_STABILITY - 0.14).abs() < 1e-12);
        assert!((WEIGHT_NET_QUALITY - 0.12).abs() < 1e-12);
        assert!((WEIGHT_NET_LATENCY - 0.06).abs() < 1e-12);
        assert!((WEIGHT_NET_JITTER - 0.06).abs() < 1e-12);
        assert!((safety_sum - 1.0).abs() < 1e-12);
        assert!(((WEIGHT_NET_LATENCY + WEIGHT_NET_JITTER) - WEIGHT_NET_QUALITY).abs() < 1e-12);
        assert_eq!(JITTER_WARN_MS, 50);
        assert_eq!(JITTER_BAD_MS, 150);
        assert!((DROP_WARN_MIN_PCT - 0.5).abs() < 1e-12);
        assert!((DROP_SEVERE_PCT - 20.0).abs() < 1e-12);
        assert!((DROP_HEALED_PENALTY_RETENTION - 0.6).abs() < 1e-12);
        assert!((DROP_FLAKY_SCORE_CAP - 82.0).abs() < 1e-12);
        assert!((DROP_PREFERRED_MAX_PCT - 10.0).abs() < 1e-12);
        assert_eq!(NODE_SCORE_NON_ISOLATED_MIN, 36);
        assert_eq!(NODE_SCORE_NON_ISOLATED_MAX, 100);
        assert_eq!(NODE_SCORE_HOSTING_CAP, 86);
        assert_eq!(NODE_SCORE_DRIFT_ONCE_CAP, 86);
        assert_eq!(NODE_SCORE_SAME_REGION_POOL_CAP, 82);
        assert_eq!(NODE_SCORE_CROSS_REGION_POOL_CAP, 78);
        assert_eq!(NODE_SCORE_JITTER_WARN_CAP, 88);
        assert_eq!(NODE_SCORE_JITTER_BAD_CAP, 78);
        assert_eq!(NODE_SCORE_HIGH_HISTORICAL_DROP_CAP, 85);
        assert_eq!(NODE_SCORE_HIGH_FLAKY_DROP_CAP, 80);
        assert_eq!(NODE_SCORE_ISOLATED_CAP, 35);
        assert_eq!(NODE_SCORE_ISOLATED_BLOCKED_CAP, 25);

        assert!((WEIGHT_LATENCY - 0.37).abs() < 1e-12);
        assert!((WEIGHT_JITTER - 0.25).abs() < 1e-12);
        assert!((WEIGHT_DROP_RATE - 0.24).abs() < 1e-12);
        assert!((WEIGHT_STABILITY - 0.14).abs() < 1e-12);
        let weight_sum = WEIGHT_LATENCY + WEIGHT_JITTER + WEIGHT_DROP_RATE + WEIGHT_STABILITY;
        assert!((weight_sum - 1.0).abs() < 1e-12);
        assert_eq!(LATENCY_WARN_MS, 133);
        assert!((DROP_RATE_REDLINE - 7.8).abs() < 1e-12);

        assert_eq!(
            BRAND_SHIELD_OUTLINE_PATH,
            "M12 22.05s8-4 8-10.02V5.09l-8-3.09-8 3.09v7.06c0 6 8 10.02 8 10.02z"
        );
        assert_eq!(BRAND_SHIELD_CHECK_PATH, "m9 12.05 2 2 4-4");
    }

    #[test]
    fn node_score_uses_four_dimensional_weights_and_redlines() {
        let high = calculate_node_quality_score(Some(42), 4.0, 0.0, 100.0);
        assert!(high >= 94);

        let warn_lat = calculate_node_quality_score(Some(LATENCY_WARN_MS), 10.0, 0.2, 95.0);
        let over_redline = calculate_node_quality_score(Some(220), 40.0, DROP_RATE_REDLINE, 50.0);
        assert!(warn_lat > over_redline);
        assert!(over_redline < 50);
    }

    #[test]
    fn network_experience_score_is_continuous_across_latency_and_jitter_segments() {
        let (lat80, jit0) = calculate_network_experience_score(Some(80), 0.0);
        let (lat150, jit15) = calculate_network_experience_score(Some(150), 15.0);
        let (lat220, jit50) = calculate_network_experience_score(Some(220), 50.0);
        let (lat300, jit100) = calculate_network_experience_score(Some(300), 100.0);
        let (lat400, jit150) = calculate_network_experience_score(Some(400), 150.0);
        let (lat500, jit200) = calculate_network_experience_score(Some(500), 200.0);
        let (lat800, jit250) = calculate_network_experience_score(Some(800), 250.0);
        let (lat_none, jit300) = calculate_network_experience_score(None, 300.0);
        let (_, jit_neg) = calculate_network_experience_score(Some(80), -5.0);

        assert!((lat80 - 100.0).abs() < 1e-12);
        assert!((lat150 - 88.0).abs() < 1e-12);
        assert!((lat220 - 70.0).abs() < 1e-12);
        assert!((lat300 - 50.0).abs() < 1e-12);
        assert!((lat400 - 37.5).abs() < 1e-12);
        assert!((lat500 - 25.0).abs() < 1e-12);
        assert!((lat800 - 15.0).abs() < 1e-12);
        assert!((lat_none - 30.0).abs() < 1e-12);
        assert!(lat_none < lat300, "缺失延迟兜底分不得高于 300ms 实测节点");

        assert!((jit0 - 100.0).abs() < 1e-12);
        assert!((jit_neg - 100.0).abs() < 1e-12);
        assert!((jit15 - 100.0).abs() < 1e-12);
        assert!((jit50 - 65.0).abs() < 1e-12);
        assert!((jit100 - 30.0).abs() < 1e-12);
        assert!((jit150 - 10.0).abs() < 1e-12);
        assert!((jit200 - 5.0).abs() < 1e-12);
        assert!((jit250 - 0.0).abs() < 1e-12);
        assert!((jit300 - 0.0).abs() < 1e-12);
    }
}
