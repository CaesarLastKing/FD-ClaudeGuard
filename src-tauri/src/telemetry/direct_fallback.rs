//! 遥测外发的“直连回退”单一判定原语、云端响应校验、隐私安全 POST 封装与单飞在途标记 RAII 守卫。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// 出站路由三态（TELEM-01 Fail-Closed）：仅 `ConfirmedOffline` 允许直连，
/// `Unknown`（首检未完成 / 锁读失败 / 探测未决或信号矛盾 / 旧离线快照过期 / 在线但端口无效）一律拒绝直连，绝不暴露宿主机真实公网 IP。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ProxyRouteState {
    Online(u16),
    ConfirmedOffline,
    #[default]
    Unknown,
}

/// 控制端三态探测结果（TELEM-01 Fail-Closed）：
/// 严格区分控制端在线、全部候选明确不存在/ConnectionRefused 与 超时/非 200/其他未决异常
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControllerProbe {
    Present,
    ConfirmedAbsent,
    Indeterminate,
}

/// 本地混合代理端口三态探测结果（严格区分明确拒绝与超时/未决，杜绝瞬态卡顿误判为 ConfirmedOffline）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalPortProbe {
    Open,
    Refused,
    Indeterminate,
}

/// 确认离线状态允许直连的最大新鲜度窗口（5 分钟）；超时未复核的旧离线快照退回 Unknown 拒绝直连
pub(crate) const OFFLINE_STATE_FRESHNESS_MS: u64 = 5 * 60 * 1000;

/// 单一分类原语：从真实探测结果推导代理三态路由
/// - 仅当控制端存在且本地混合端口明确打开且 `mixed_port > 0` 时返回 `Online(mixed_port)`；
/// - 仅当控制端全部候选明确缺失（`ConfirmedAbsent`）且本地端口明确 `ConnectionRefused` 且 `mixed_port > 0` 时才返回 `ConfirmedOffline`；
/// - 任何控制端超时/请求错误/信号矛盾、混合端口未决、或零端口一律 Fail-Closed 返回 `Unknown`。
pub(crate) fn classify_proxy_probe_route_state(
    controller_probe: ControllerProbe,
    port_probe: LocalPortProbe,
    mixed_port: u16,
) -> ProxyRouteState {
    if mixed_port == 0 {
        return ProxyRouteState::Unknown;
    }
    match (controller_probe, port_probe) {
        (ControllerProbe::Present, LocalPortProbe::Open) => ProxyRouteState::Online(mixed_port),
        (ControllerProbe::ConfirmedAbsent, LocalPortProbe::Refused) => {
            ProxyRouteState::ConfirmedOffline
        }
        _ => ProxyRouteState::Unknown,
    }
}

/// 带新鲜度与时钟回拨校验的出站路由生效原语：
/// 仅新鲜（`0 < observed_at_ms <= now_ms` 且距今 `<= OFFLINE_STATE_FRESHNESS_MS`）的 `ConfirmedOffline` 放行直连，
/// 过期或时钟回拨一律 Fail-Closed 退回 `Unknown`。
pub(crate) fn resolve_effective_proxy_route_state(
    route_state: ProxyRouteState,
    observed_at_ms: u64,
    now_ms: u64,
) -> ProxyRouteState {
    match route_state {
        ProxyRouteState::Online(p) if p > 0 => ProxyRouteState::Online(p),
        ProxyRouteState::Online(_) | ProxyRouteState::Unknown => ProxyRouteState::Unknown,
        ProxyRouteState::ConfirmedOffline => {
            let fresh = observed_at_ms > 0
                && observed_at_ms <= now_ms
                && match (i64::try_from(observed_at_ms), i64::try_from(now_ms)) {
                    (Ok(obs), Ok(now)) => crate::config::elapsed_ms_checked(obs, now)
                        .is_some_and(|ms| ms <= OFFLINE_STATE_FRESHNESS_MS),
                    _ => false,
                };
            if fresh {
                ProxyRouteState::ConfirmedOffline
            } else {
                ProxyRouteState::Unknown
            }
        }
    }
}

/// TELEM-01：当本机 Clash 代理在线时构造走 `127.0.0.1:{port}` 的一次性 HTTP 客户端（隐藏用户家庭宽带真实公网 IP）
pub(crate) fn build_proxied_http_client(
    clash_online: bool,
    clash_port: u16,
    timeout: Duration,
) -> Option<reqwest::Client> {
    if !clash_online || clash_port == 0 {
        return None;
    }
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{clash_port}")).map_err(|e| crate::cmd_obs::note("telemetry", "build_proxied_client", "proxy_url", &e.to_string())).ok()?;
    reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .build()
        .map_err(|e| crate::cmd_obs::note("telemetry", "build_proxied_client", "client_build", &e.to_string()))
        .ok()
}

/// 代理请求失败后是否允许回退直连：仅当本机 Clash 不在线时允许；
/// Clash 在线即使代理失败也必须放弃，绝不裸连暴露用户住宅真实公网 IP。
#[allow(dead_code)]
pub(crate) fn allow_direct_fallback(clash_online: bool) -> bool {
    !clash_online
}

/// 纯函数：判断休眠唤醒/切网预阻断退出事件是否应当上报 L2 遥测。
/// 仅在触发断网保护或未正常恢复/未释放时返回 `true`；常规正常恢复（info 级）不上报，避免耗尽每日 3 批故障配额。
pub(crate) fn should_report_wake_preblock_exit_telemetry(
    recovered: bool,
    released: bool,
    killswitch_triggered: bool,
) -> bool {
    killswitch_triggered || !recovered || !released
}

/// 纯函数：校验云端响应体 JSON 是否显式包含 `"ok": true`
pub(crate) fn parse_cloud_ok_value(val: &serde_json::Value) -> bool {
    val.get("ok").and_then(|v| v.as_bool()) == Some(true)
}

/// 校验云端响应：要求 HTTP 2xx 且响应 JSON 含 `"ok": true`，返回 `(http_status, accepted)`。
pub(crate) async fn verify_cloud_ok_response(resp: reqwest::Response) -> (u16, bool) {
    let status = resp.status();
    let code = status.as_u16();
    if !status.is_success() {
        return (code, false);
    }
    match resp.json::<serde_json::Value>().await {
        Ok(val) => (code, parse_cloud_ok_value(&val)),
        Err(e) => {
            crate::cmd_obs::note("telemetry", "verify_cloud_ok_response", "json_parse", &e.to_string());
            (code, false)
        }
    }
}

/// 云端 JSON POST 结果（遵循 TELEM-01 隐私红线：Clash 在线仅走代理，绝不回退直连）
pub(crate) struct CloudPostOutcome {
    pub via_proxy: bool,
    pub proxy_port: Option<u16>,
    pub status: Option<u16>,
    pub accepted: bool,
    pub reason: &'static str,
    pub error_detail: Option<String>,
}

/// 内部辅助：发送 JSON POST 并用 `verify_cloud_ok_response` 校验 HTTP 2xx 且 JSON `ok == true`
async fn send_and_verify_json(
    client: &reqwest::Client,
    url: &str,
    payload: &serde_json::Value,
    via_proxy: bool,
    proxy_port: Option<u16>,
) -> CloudPostOutcome {
    let route_label = match proxy_port {
        Some(p) if via_proxy => format!("代理:{p}"),
        _ => "直连".to_string(),
    };
    match client.post(url).json(payload).send().await {
        Ok(resp) => {
            let (code, accepted) = verify_cloud_ok_response(resp).await;
            let reason = if accepted {
                "ok"
            } else if (200..300).contains(&code) {
                "cloud_rejected"
            } else {
                "http_status"
            };
            CloudPostOutcome {
                via_proxy,
                proxy_port,
                status: Some(code),
                accepted,
                reason,
                error_detail: (!accepted)
                    .then(|| format!("{route_label} 响应 HTTP {code} (ok!=true)")),
            }
        }
        Err(e) => CloudPostOutcome {
            via_proxy,
            proxy_port,
            status: None,
            accepted: false,
            reason: if e.is_timeout() {
                "timeout"
            } else {
                "network_error"
            },
            error_detail: Some(format!("{route_label} 网络异常: {e}")),
        },
    }
}

/// TELEM-01 三态 Fail-Closed 出站封装：
/// - `ProxyRouteState::Unknown`：直接拒绝且零网络请求，绝不直连暴露住宅真 IP；
/// - `ProxyRouteState::Online(port)`：仅经 `127.0.0.1:{port}` 发送，失败绝不回退直连；
/// - `ProxyRouteState::ConfirmedOffline`：才使用直连客户端并校验 `HTTP 2xx && ok == true`。
pub(crate) async fn post_json_with_privacy_state(
    url: &str,
    payload: &serde_json::Value,
    route_state: ProxyRouteState,
    proxy_timeout: Duration,
    direct_client: Option<&reqwest::Client>,
    direct_timeout: Duration,
) -> CloudPostOutcome {
    match route_state {
        ProxyRouteState::Unknown => CloudPostOutcome {
            via_proxy: false,
            proxy_port: None,
            status: None,
            accepted: false,
            reason: "proxy_state_unknown",
            error_detail: Some(
                "本机代理状态尚未确认（首检未完成/读取失败/端口无效），按 TELEM-01 拒绝直连"
                    .into(),
            ),
        },
        ProxyRouteState::Online(clash_port) => {
            let Some(client) = build_proxied_http_client(true, clash_port, proxy_timeout) else {
                return CloudPostOutcome {
                    via_proxy: true,
                    proxy_port: (clash_port > 0).then_some(clash_port),
                    status: None,
                    accepted: false,
                    reason: "proxy_client_unavailable",
                    error_detail: Some(format!(
                        "本机 Clash 在线但无法构建本地代理客户端(port={clash_port})，按 TELEM-01 放弃直连"
                    )),
                };
            };
            send_and_verify_json(&client, url, payload, true, Some(clash_port)).await
        }
        ProxyRouteState::ConfirmedOffline => {
            if let Some(client) = direct_client {
                return send_and_verify_json(client, url, payload, false, None).await;
            }
            match reqwest::Client::builder().timeout(direct_timeout).build() {
                Ok(client) => send_and_verify_json(&client, url, payload, false, None).await,
                Err(e) => CloudPostOutcome {
                    via_proxy: false,
                    proxy_port: None,
                    status: None,
                    accepted: false,
                    reason: "client_build_error",
                    error_detail: Some(format!("构建直连客户端失败: {e}")),
                },
            }
        }
    }
}

/// 记录 L2 遥测批次上报结果（成功记 INFO 轻日志含事件数与 viaProxy，失败记 log_failure）
pub(super) fn log_l2_batch_outcome(outcome: &CloudPostOutcome, event_count: usize, elapsed_ms: u64) {
    let meta = Some(serde_json::json!({
        "eventCount": event_count,
        "viaProxy": outcome.via_proxy,
        "status": outcome.status,
    }));
    if outcome.accepted {
        crate::logger::log_event(
            "INFO",
            "telemetry",
            "l2_batch_sent",
            Some(elapsed_ms),
            format!("L2 遥测批次已送达（{event_count} 条 | viaProxy={}）", outcome.via_proxy),
            meta,
        );
    } else {
        crate::logger::log_failure(
            "telemetry",
            "l2_batch_failed",
            outcome.reason,
            Some(elapsed_ms),
            outcome.error_detail.as_deref().unwrap_or("L2 遥测批次未被云端接受"),
            meta,
        );
    }
}

/// 记录匿名心跳上报结果（start/stop 成功记 INFO，tick 成功不刷屏，任一失败记 log_failure）
pub(super) fn log_heartbeat_outcome(outcome: &CloudPostOutcome, event: &str, elapsed_ms: u64) {
    let meta = Some(serde_json::json!({
        "event": event,
        "viaProxy": outcome.via_proxy,
        "status": outcome.status,
    }));
    if outcome.accepted {
        if event != "tick" {
            crate::logger::log_event(
                "INFO",
                "telemetry",
                "heartbeat_sent",
                Some(elapsed_ms),
                format!("匿名心跳({event})已送达（viaProxy={}）", outcome.via_proxy),
                meta,
            );
        }
    } else {
        crate::logger::log_failure(
            "telemetry",
            "heartbeat_failed",
            outcome.reason,
            Some(elapsed_ms),
            format!(
                "匿名心跳({event})发送失败：{}",
                outcome.error_detail.as_deref().unwrap_or("未知错误")
            ),
            meta,
        );
    }
}

/// 在途标记守卫：构造时抢占，Drop 时无条件复位（覆盖 future 取消 / panic / 提前 return）。
pub(super) struct InFlightGuard(&'static AtomicBool);

impl InFlightGuard {
    /// 抢占成功返回守卫；已有在途返回 `None`。
    pub(super) fn try_acquire(flag: &'static AtomicBool) -> Option<Self> {
        if flag.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Self(flag))
        }
    }

    /// 接管已由 `compare_exchange` 抢占的标记（Drop 时复位）。
    pub(super) fn adopt(flag: &'static AtomicBool) -> Self {
        Self(flag)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
#[path = "direct_fallback_tests.rs"]
mod tests;
