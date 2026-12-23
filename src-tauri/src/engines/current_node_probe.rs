//! 当前锁定节点原地只读深度探测模块
//!
//! 设计边界：
//! - 与批量深度核验共享 `mihomo` 原子单飞互斥锁（`try_acquire_in_place_probe_lock`），消灭 TOCTOU 并发切点污染；
//! - 绝不调用 `select_proxy_in_group` 切换 `Claude-Fixed` 策略组，因此不会引发 Claude 运行中串 IP；
//! - 探测完成后复核 `Claude-Fixed.now` 是否在探测期间被外部切换，若发生漂移立即撤销落盘防跨节点污染缓存；
//! - 探测全程走结构化日志 `logger::log_event` / `logger::log_failure`，保留原因码与耗时。

use std::time::Instant;

use crate::logger;
use crate::mihomo::{
    audit_claude_rules, commit_staged_deep_node_probe, discover_endpoint, extract_proxy_group,
    fetch_configs, fetch_proxies_raw, fetch_rules_raw, is_deep_audit_running,
    is_in_place_probe_running, probe_single_node_deep_staged, try_acquire_in_place_probe_lock,
};

/// 原地探测返回的结构化结果摘要
#[derive(Debug, Clone)]
pub struct CurrentNodeProbeOutcome {
    pub node_name: String,
    pub ok: bool,
    pub claude_label: String,
    pub elapsed_ms: u64,
}

/// 当批量深度核验因原地单测持锁而抢锁失败时，返回清晰的拒绝结果
pub fn reject_deep_audit_while_in_place_busy(
    auto_silent: bool,
) -> Result<crate::mihomo::DeepAuditProgress, String> {
    let msg = "当前锁定节点正在原地重测中，请稍候完成后再启动批量核验。".to_string();
    if auto_silent {
        logger::log_info("node_audit", &msg);
        return Ok(crate::mihomo::DeepAuditProgress {
            running: false,
            phase: "blocked".into(),
            message: msg,
            ..Default::default()
        });
    }
    Err(crate::cmd_obs::err("spawn_deep_node_audit_task", msg))
}

/// 综合评估原地探测结果是否满足可用安全底线（与 preflight / 严格节点分级口径 100% 一致）
pub fn is_probe_result_healthy(
    claude_status: &str,
    risk_level: &str,
    blocked_country: bool,
    cf_blocked: bool,
) -> bool {
    claude_status == "ok"
        && !blocked_country
        && !cf_blocked
        && !matches!(risk_level, "abuser" | "proxy")
}

/// 校验原地单测当前锁定节点的前置安全条件（不拦截运行中的 Claude 进程）
pub fn validate_in_place_probe_preconditions(
    deep_audit_running: bool,
    clash_mode: Option<&str>,
    current_node: &str,
) -> Result<(), (&'static str, String)> {
    if deep_audit_running {
        return Err((
            "busy",
            "后台批量节点核验正在进行中，请等待完成或先停止后再重测当前节点。".into(),
        ));
    }
    if let Some(mode) = clash_mode {
        if mode.eq_ignore_ascii_case("direct") {
            return Err((
                "invalid_mode",
                "当前 Clash 处于全局直连 (DIRECT) 模式，请先切回「规则 (Rule)」模式后再测当前锁定节点。".into(),
            ));
        }
        if mode.eq_ignore_ascii_case("global") {
            return Err((
                "invalid_mode",
                "当前 Clash 处于全局 (GLOBAL) 模式，为避免测错非锁定节点并污染缓存，请先切回「规则 (Rule)」模式。".into(),
            ));
        }
    }
    let trimmed = current_node.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("未创建")
        || trimmed.eq_ignore_ascii_case("DIRECT")
        || trimmed.eq_ignore_ascii_case("REJECT")
    {
        return Err((
            "not_ready",
            "尚未锁定有效的代理节点，请先在 Clash 中完成 Claude-Fixed 策略组配置。".into(),
        ));
    }
    Ok(())
}

/// 校验 Mihomo 运行态 `/rules` 中 Claude 核心分流规则与出口监测域规则仍在位（FIX-02 & FIX-06 S2 共用）：
/// 防止规则丢失或被其他规则抢占时，经 `mixed_port` 把直连/非 `Claude-Fixed` 出口写进当前锁定节点的 72h 缓存，或在唤醒安全窗误判放行。
pub fn validate_core_routing_rules_intact(
    rules: &[serde_json::Value],
) -> Result<(), (&'static str, String)> {
    if rules.is_empty() {
        return Err((
            "rules_empty",
            "Mihomo 当前分流规则列表为空，Claude-Fixed 核心分流尚未生效，请先在控制台修复规则锁死。".into(),
        ));
    }
    let audit = audit_claude_rules(rules, None, None, false);
    if !audit.core_domains_missing.is_empty()
        || !audit.core_domains_hijacked.is_empty()
        || !audit.exit_probe_missing.is_empty()
    {
        let mut details = Vec::new();
        if !audit.core_domains_missing.is_empty() {
            details.push(format!("缺失核心域 {}", audit.core_domains_missing.len()));
        }
        if !audit.core_domains_hijacked.is_empty() {
            details.push(format!("核心域被抢占 {}", audit.core_domains_hijacked.len()));
        }
        if !audit.exit_probe_missing.is_empty() {
            details.push(format!("缺失出口探测域 {}", audit.exit_probe_missing.len()));
        }
        return Err((
            "rules_missing",
            format!(
                "Claude-Fixed 核心分流规则不完整（{}），已拒绝原地测速以防直连出口污染节点缓存，请先在控制台修复规则锁死。",
                details.join(" / ")
            ),
        ));
    }
    Ok(())
}

async fn ensure_live_routing_rules_intact(
    ep: &crate::mihomo::MihomoEndpoint,
    current_node: &str,
    started: Instant,
) -> Result<(), String> {
    let rules = match fetch_rules_raw(ep).await {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("读取 Mihomo 分流规则失败：{e}");
            logger::log_failure(
                "current_node_probe",
                "fetch_rules_raw",
                "io_error",
                Some(started.elapsed().as_millis() as u64),
                &msg,
                None,
            );
            return Err(msg);
        }
    };
    if let Err((code, msg)) = validate_core_routing_rules_intact(&rules) {
        logger::log_failure(
            "current_node_probe",
            "rules_integrity",
            code,
            Some(started.elapsed().as_millis() as u64),
            &msg,
            Some(serde_json::json!({ "node": current_node, "ruleCount": rules.len() })),
        );
        return Err(msg);
    }
    Ok(())
}

/// 纯函数：复核探测完成后的实时选定节点是否仍与探测目标一致（B5：防探测 A 期间切到 B 时写脏 A 的稳定性与缓存）
pub(crate) fn ensure_probed_node_still_active(
    expected_node: &str,
    after_now: Option<&str>,
) -> Result<(), String> {
    if after_now.map(str::trim) != Some(expected_node.trim()) {
        return Err(format!(
            "探测期间策略组节点已由「{expected_node}」切换为「{}」，已放弃提交本次探测结果以防串节点污染。",
            after_now.unwrap_or("未知")
        ));
    }
    Ok(())
}

async fn verify_node_unchanged_after_probe(
    ep: &crate::mihomo::MihomoEndpoint,
    current_node: &str,
    started: Instant,
) -> Result<(), String> {
    let after_now = match fetch_proxies_raw(ep).await {
        Ok(p) => extract_proxy_group(&p, "Claude-Fixed").map(|g| g.now),
        Err(e) => {
            logger::log_swallow("current_node_probe", "post_probe_fetch_proxies_failed", &e);
            None
        }
    };
    if let Err(msg) = ensure_probed_node_still_active(current_node, after_now.as_deref()) {
        logger::log_failure(
            "current_node_probe",
            "post_probe_node_verify",
            "node_changed",
            Some(started.elapsed().as_millis() as u64),
            &msg,
            Some(serde_json::json!({ "expected": current_node, "actual": after_now })),
        );
        return Err(msg);
    }
    Ok(())
}

/// 对 `Claude-Fixed` 当前已锁定节点执行原地深度核验（绝不切换策略组，Claude 运行中也可安全执行）
pub async fn probe_current_locked_node_in_place() -> Result<CurrentNodeProbeOutcome, String> {
    let started = Instant::now();
    // 原子抢占与批量核验互斥的单飞锁，彻底封堵 TOCTOU 竞态
    let Some(_probe_guard) = try_acquire_in_place_probe_lock() else {
        let msg = if is_in_place_probe_running() {
            "当前锁定节点正在原地重测中，请稍候...".to_string()
        } else if crate::mihomo::is_agy_auth_verify_running() {
            "AGY 真实登录核验正在执行中，请稍候完成后再重测当前节点。".to_string()
        } else {
            "后台批量节点核验正在进行中，请等待完成或先停止后再重测当前节点。".to_string()
        };
        logger::log_failure(
            "current_node_probe",
            "probe_rejected",
            "busy",
            Some(started.elapsed().as_millis() as u64),
            &msg,
            None,
        );
        return Err(msg);
    };

    if is_deep_audit_running() {
        let (_, msg) =
            validate_in_place_probe_preconditions(true, None, "placeholder").unwrap_err();
        logger::log_failure(
            "current_node_probe",
            "probe_rejected",
            "busy",
            Some(started.elapsed().as_millis() as u64),
            &msg,
            None,
        );
        return Err(msg);
    }

    let Some(ep) = discover_endpoint().await else {
        let msg = "未检测到在线的 Clash Verge Mihomo 命名管道，请先确认代理客户端在线。".to_string();
        logger::log_failure(
            "current_node_probe",
            "discover_endpoint",
            "not_ready",
            Some(started.elapsed().as_millis() as u64),
            &msg,
            None,
        );
        return Err(msg);
    };

    let m_cfg_opt = fetch_configs(&ep).await.ok();
    let mode_ref = m_cfg_opt.as_ref().map(|c| c.mode.as_str());
    let proxies = match fetch_proxies_raw(&ep).await {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("读取 Mihomo 策略组失败：{e}");
            logger::log_failure(
                "current_node_probe",
                "fetch_proxies_raw",
                "io_error",
                Some(started.elapsed().as_millis() as u64),
                &msg,
                None,
            );
            return Err(msg);
        }
    };

    let Some(group) = extract_proxy_group(&proxies, "Claude-Fixed") else {
        let msg = "尚未创建 Claude-Fixed 策略组，请先在控制台完成规则锁死配置。".to_string();
        logger::log_failure(
            "current_node_probe",
            "extract_proxy_group",
            "not_ready",
            Some(started.elapsed().as_millis() as u64),
            &msg,
            None,
        );
        return Err(msg);
    };

    let current_node = group.now.clone();
    if let Err((code, msg)) =
        validate_in_place_probe_preconditions(false, mode_ref, &current_node)
    {
        logger::log_failure(
            "current_node_probe",
            "preconditions",
            code,
            Some(started.elapsed().as_millis() as u64),
            &msg,
            Some(serde_json::json!({ "node": current_node, "mode": mode_ref })),
        );
        return Err(msg);
    }

    let mixed_port = match m_cfg_opt {
        Some(c) => c.mixed_port,
        None => crate::preflight::resolve_active_mixed_port().await,
    };

    ensure_live_routing_rules_intact(&ep, &current_node, started).await?;

    // B5：先执行无副作用纯探测，复核 Claude-Fixed 节点未切换后再提交稳定性历史与磁盘缓存，彻底避免写脏原节点 A
    let staged = probe_single_node_deep_staged(&current_node, mixed_port, true).await;

    verify_node_unchanged_after_probe(&ep, &current_node, started).await?;

    let rec = commit_staged_deep_node_probe(staged);

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let ok = is_probe_result_healthy(
        &rec.claude_status,
        &rec.risk_level,
        rec.blocked_country,
        rec.cf_blocked,
    );

    logger::log_event(
        if ok { "INFO" } else { "WARN" },
        "current_node_probe",
        "in_place_probe_done",
        Some(elapsed_ms),
        format!(
            "当前锁定节点原地重测完成: node={current_node} ok={ok} risk={} claude={} cc={} ip={} ({elapsed_ms}ms)",
            rec.risk_level, rec.claude_label, rec.country_code, rec.masked_ip
        ),
        Some(serde_json::json!({
            "node": current_node,
            "ok": ok,
            "riskLevel": rec.risk_level,
            "claudeStatus": rec.claude_status,
            "claudeLabel": rec.claude_label,
            "countryCode": rec.country_code,
            "cfBlocked": rec.cf_blocked,
            "blockedCountry": rec.blocked_country,
        })),
    );

    Ok(CurrentNodeProbeOutcome {
        node_name: current_node,
        ok,
        claude_label: rec.claude_label,
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        is_probe_result_healthy, validate_core_routing_rules_intact,
        validate_in_place_probe_preconditions,
    };
    use crate::mihomo::{
        is_deep_audit_running, is_in_place_probe_running, release_deep_audit_lock,
        try_acquire_deep_audit_lock, try_acquire_in_place_probe_lock,
    };

    #[test]
    fn rejects_when_deep_audit_running() {
        let err = validate_in_place_probe_preconditions(true, Some("rule"), "UnitedStates 02")
            .unwrap_err();
        assert_eq!(err.0, "busy");
    }

    #[test]
    fn rejects_direct_and_global_modes() {
        let direct =
            validate_in_place_probe_preconditions(false, Some("direct"), "US 02").unwrap_err();
        assert_eq!(direct.0, "invalid_mode");
        let global =
            validate_in_place_probe_preconditions(false, Some("GLOBAL"), "US 02").unwrap_err();
        assert_eq!(global.0, "invalid_mode");
    }

    #[test]
    fn rejects_empty_or_direct_placeholder_nodes() {
        for bad in ["", "   ", "未创建", "DIRECT", "REJECT"] {
            let err =
                validate_in_place_probe_preconditions(false, Some("rule"), bad).unwrap_err();
            assert_eq!(err.0, "not_ready", "node={bad}");
        }
    }

    #[test]
    fn allows_rule_mode_with_valid_locked_node() {
        assert!(
            validate_in_place_probe_preconditions(false, Some("rule"), "UnitedStates 02").is_ok()
        );
        assert!(validate_in_place_probe_preconditions(false, None, "UnitedStates 02").is_ok());
    }

    #[test]
    fn high_risk_ip_is_never_marked_healthy() {
        assert!(is_probe_result_healthy("ok", "isp", false, false));
        assert!(!is_probe_result_healthy("ok", "abuser", false, false));
        assert!(!is_probe_result_healthy("ok", "proxy", false, false));
        assert!(!is_probe_result_healthy("ok", "isp", true, false));
        assert!(!is_probe_result_healthy("ok", "isp", false, true));
        assert!(!is_probe_result_healthy("unknown", "isp", false, false));
    }

    #[test]
    fn in_place_and_deep_audit_locks_are_strictly_mutually_exclusive() {
        // 1. 持有原地单测锁时，批量核验锁抢占必失败且不会误置 is_deep_audit_running
        {
            let guard = try_acquire_in_place_probe_lock().expect("in-place lock available");
            assert!(is_in_place_probe_running());
            assert!(!is_deep_audit_running());
            assert!(
                !try_acquire_deep_audit_lock(),
                "批量核验锁必须与原地单测锁强互斥"
            );
            assert!(
                try_acquire_in_place_probe_lock().is_none(),
                "禁止重入原地单测锁"
            );
            drop(guard);
        }
        assert!(!is_in_place_probe_running());

        // 2. 持有批量核验锁时，原地单测锁抢占必失败，释放后恢复可抢占
        assert!(try_acquire_deep_audit_lock());
        assert!(is_deep_audit_running());
        assert!(
            try_acquire_in_place_probe_lock().is_none(),
            "原地单测锁必须与批量核验锁强互斥"
        );
        release_deep_audit_lock();
        assert!(!is_deep_audit_running());
        let g2 = try_acquire_in_place_probe_lock().expect("lock released cleanly");
        drop(g2);
    }

    #[test]
    fn fix02_validate_core_routing_rules_intact_rejects_missing_or_hijacked_rules() {
        // 反例 1：空规则表必须拦截
        let empty_err = validate_core_routing_rules_intact(&[]).unwrap_err();
        assert_eq!(empty_err.0, "rules_empty");

        // 构造完整核心域 + 出口探测域规则集合
        let mut full_rules = Vec::new();
        for &dom in crate::mihomo::CLAUDE_CORE_DOMAINS
            .iter()
            .chain(crate::mihomo::EXIT_PROBE_DOMAINS.iter())
        {
            full_rules.push(serde_json::json!({
                "type": "DomainSuffix",
                "payload": dom,
                "proxy": "Claude-Fixed"
            }));
        }
        assert!(validate_core_routing_rules_intact(&full_rules).is_ok());

        // 反例 2：缺失出口探测域（ipapi.is 等会掉入直连污染 72h 缓存）必须拦截
        let without_exit_probe: Vec<_> = full_rules
            .iter()
            .filter(|r| r["payload"] != "ipapi.is")
            .cloned()
            .collect();
        let err_missing = validate_core_routing_rules_intact(&without_exit_probe).unwrap_err();
        assert_eq!(err_missing.0, "rules_missing");

        // 反例 3：顶层 DIRECT 规则抢占 claude.ai 必须拦截
        let mut hijacked = vec![serde_json::json!({
            "type": "DomainSuffix",
            "payload": "claude.ai",
            "proxy": "DIRECT"
        })];
        hijacked.extend(full_rules);
        let err_hijack = validate_core_routing_rules_intact(&hijacked).unwrap_err();
        assert_eq!(err_hijack.0, "rules_missing");
    }

    #[test]
    fn b5_ensure_probed_node_still_active_blocks_commit_on_node_switch() {
        assert!(super::ensure_probed_node_still_active("US-Node-A", Some("US-Node-A")).is_ok());
        assert!(super::ensure_probed_node_still_active("US-Node-A", Some("  US-Node-A  ")).is_ok());
        let err_switched =
            super::ensure_probed_node_still_active("US-Node-A", Some("JP-Node-B")).unwrap_err();
        assert!(err_switched.contains("US-Node-A"));
        assert!(err_switched.contains("JP-Node-B"));
        assert!(super::ensure_probed_node_still_active("US-Node-A", None).is_err());
    }
}
