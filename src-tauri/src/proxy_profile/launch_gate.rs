use super::{inspect, Outcome, ProxyProfile, ProxyReport, TARGETS};
use std::time::Instant;

fn check_passed(report: &ProxyReport, target: &str) -> bool {
    report
        .checks
        .iter()
        .any(|check| check.target == target && check.outcome == Outcome::Ok)
}

fn preflight_failure(report: &ProxyReport, flclash: bool) -> Option<(&'static str, &'static str)> {
    if report
        .checks
        .iter()
        .any(|check| check.outcome == Outcome::ControllerAuthFailed)
    {
        return Some(("controller_auth_failed", "FlClash 控制接口鉴权失败。"));
    }
    if flclash
        && (!["/configs", "/rules", "/connections"]
            .iter()
            .all(|target| check_passed(report, target))
            || report.rule_mode != Some(true)
            || report.rule_count.unwrap_or(0) == 0
            || report
                .claude_routes
                .as_ref()
                .is_some_and(|routes| routes.direct > 0))
    {
        return Some((
            "controller_unverified",
            "FlClash 控制接口、规则模式或 Claude 分流检查未通过。",
        ));
    }
    if !TARGETS
        .iter()
        .all(|(target, _)| check_passed(report, target))
    {
        return Some(("proxy_unavailable", "备用代理连通性预检未通过。"));
    }
    None
}

pub(crate) async fn alternate_launch(profile: ProxyProfile) -> Result<String, String> {
    let started = Instant::now();
    let flclash = matches!(&profile, ProxyProfile::FlClash { .. });
    let report = inspect(profile).await;
    let (reason, message) = match preflight_failure(&report, flclash) {
        Some(failure) => failure,
        None => egress_unavailable().await,
    };
    crate::logger::log_failure(
        "proxy_profile",
        "alternate_launch_blocked",
        reason,
        Some(started.elapsed().as_millis() as u64),
        message,
        None,
    );
    Err(message.into())
}

#[cfg(windows)]
async fn egress_unavailable() -> (&'static str, &'static str) {
    use super::windows_egress::EgressSession;
    let started = Instant::now();
    match tokio::task::spawn_blocking(|| EgressSession::open()?.check_write_access()).await {
        Ok(Ok(())) => (
            "egress_policy_not_ready",
            "代理预检通过。Windows 出站隔离尚未覆盖 Claude 启动，启动已阻止。",
        ),
        Ok(Err(error)) => {
            crate::logger::log_failure(
                "proxy_profile",
                "wfp_access_failed",
                "not_ready",
                Some(started.elapsed().as_millis() as u64),
                error.operation,
                Some(serde_json::json!({ "win32Code": error.code })),
            );
            (
                "egress_access_denied",
                "无法初始化 Windows 出站隔离，Claude 启动已阻止。",
            )
        }
        Err(error) => {
            crate::logger::log_swallow("proxy_profile", "wfp_access_task_failed", &error);
            (
                "egress_access_failed",
                "Windows 出站隔离检查失败，Claude 启动已阻止。",
            )
        }
    }
}

#[cfg(not(windows))]
async fn egress_unavailable() -> (&'static str, &'static str) {
    (
        "egress_unsupported",
        "备用代理安全启动需要 Windows 出站隔离。",
    )
}

#[cfg(test)]
mod tests {
    use super::{alternate_launch, preflight_failure, Outcome, ProxyProfile, ProxyReport, TARGETS};
    use crate::proxy_profile::{ObservedRoutes, ProbeCheck};

    fn check(target: &'static str, outcome: Outcome) -> ProbeCheck {
        ProbeCheck {
            target,
            outcome,
            duration_ms: 1,
            http_status: None,
        }
    }

    #[test]
    fn alternate_proxy_preflight_requires_both_explicit_proxy_targets() {
        let mut report = ProxyReport::default();
        assert_eq!(
            preflight_failure(&report, false).unwrap().0,
            "proxy_unavailable"
        );
        report
            .checks
            .extend(TARGETS.map(|(target, _)| check(target, Outcome::Ok)));
        assert!(preflight_failure(&report, false).is_none());
        assert_eq!(
            preflight_failure(&report, true).unwrap().0,
            "controller_unverified"
        );
    }

    #[test]
    fn flclash_launch_checks_auth_rules_and_observed_direct_routes() {
        let mut report = ProxyReport {
            checks: ["/configs", "/rules", "/connections"]
                .map(|target| check(target, Outcome::Ok))
                .into(),
            rule_mode: Some(true),
            rule_count: Some(3),
            claude_routes: Some(ObservedRoutes {
                direct: 1,
                other: 0,
                unknown: 0,
            }),
            ..Default::default()
        };
        report
            .checks
            .extend(TARGETS.map(|(target, _)| check(target, Outcome::Ok)));
        assert_eq!(
            preflight_failure(&report, true).unwrap().0,
            "controller_unverified"
        );
        report.claude_routes.as_mut().unwrap().direct = 0;
        assert!(preflight_failure(&report, true).is_none());
        report.checks[0].outcome = Outcome::ControllerAuthFailed;
        assert_eq!(
            preflight_failure(&report, true).unwrap().0,
            "controller_auth_failed"
        );
    }

    #[tokio::test]
    async fn invalid_alternate_profiles_stop_the_launch_without_using_verge() {
        let custom = alternate_launch(ProxyProfile::Custom {
            address: String::new(),
        })
        .await;
        assert_eq!(custom.unwrap_err(), "备用代理连通性预检未通过。");
        let flclash = alternate_launch(ProxyProfile::FlClash {
            proxy_port: 7890,
            controller_port: 7890,
            controller_secret: String::new(),
        })
        .await;
        assert_eq!(
            flclash.unwrap_err(),
            "FlClash 控制接口、规则模式或 Claude 分流检查未通过。"
        );
    }
}
