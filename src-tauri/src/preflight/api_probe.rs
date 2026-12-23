//! Anthropic API 可达性只读探针（统一 7500 ms 单调时钟总预算 + 精细原因码归因）。
//!
//! - 单一单调时钟起点在入口首行启动，统一覆盖代理校验、每轮客户端创建、请求等待与退避；
//! - 严格经本地代理发起无认证只读请求，代理配置非法时直接失败关闭（Fail-Closed），严禁回退直连；
//! - 严格保留原有 `(reachable, cf_blocked, label)` 业务返回语义，并在日志中精确区分单轮超时、
//!   总预算耗尽、剩余预算不足、连接失败、CF 403、429 限流与 5xx 服务端异常。

use serde::Serialize;
use serde_json::json;
use std::future::Future;
use std::time::{Duration, Instant};

pub(crate) const TOTAL_BUDGET_MS: u64 = 7500;
pub(crate) const ROUND_CAP_MS: u64 = 3500;
pub(crate) const BACKOFF_MS: u64 = 250;

/// 发起新一轮请求的最小有效预算阈值（400 ms）。
/// 依据：经本地 HTTP CONNECT 代理向海外合规出口新建跨洋 TCP + TLS 1.3 + `/v1/models` 首包响应
/// 至少需要约 2.5~3 个跨洋 RTT（约 350~400 ms）；无连接池复用下低于 400 ms 无法有效完成握手，
/// 故作为发起新一轮请求的最小有效预算阈值。
pub(crate) const MIN_REQUEST_BUDGET_MS: u64 = 400;
pub(crate) const MAX_ATTEMPTS: usize = 2;

const ANTHROPIC_MODELS_URL: &str = "https://api.anthropic.com/v1/models";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AttemptTrace {
    pub round: u8,
    pub budget_ms: u64,
    pub elapsed_ms: u64,
    pub reason_code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApiProbeOutcome {
    pub value: (bool, bool, String),
    pub attempts: Vec<AttemptTrace>,
    pub final_reason: &'static str,
    pub last_real_error: Option<&'static str>,
    pub logical_elapsed_ms: u64,
    pub wall_elapsed_ms: u64,
    pub over_budget_skew_ms: u64,
    pub clock_skew_ms: u64,
}

pub(crate) trait ProbeClock: Send + Sync {
    fn elapsed_ms(&self) -> u64;
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + Send;
}

struct MonotonicClock {
    origin: Instant,
}

impl ProbeClock for MonotonicClock {
    fn elapsed_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
    async fn sleep(&self, dur: Duration) {
        tokio::time::sleep(dur).await;
    }
}

#[derive(Debug, Clone)]
pub(crate) struct HttpProbeResponse {
    pub status: u16,
    pub cf_mitigated: String,
    pub server_header: String,
}

#[derive(Debug, Clone)]
pub(crate) enum WireError {
    Timeout,
    Connect(String),
    Transport(String),
}

pub(crate) trait ApiTransport: Send + Sync {
    type ProxyHandle: Clone + Send + Sync;
    type ClientHandle: Send;

    fn parse_proxy(&self, proxy_url: &str) -> Result<Self::ProxyHandle, ()>;
    fn build_client(&self, proxy: &Self::ProxyHandle, round_budget_ms: u64) -> Result<Self::ClientHandle, ()>;
    fn send_request(
        &self,
        client: Self::ClientHandle,
        send_budget_ms: u64,
    ) -> impl Future<Output = Result<HttpProbeResponse, WireError>> + Send;
}

pub(crate) struct ReqwestProxyTransport;

fn header_ascii_str(headers: &reqwest::header::HeaderMap, name: &str) -> String {
    match headers.get(name) {
        Some(v) => match v.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => String::new(),
        },
        None => String::new(),
    }
}

impl ApiTransport for ReqwestProxyTransport {
    type ProxyHandle = reqwest::Proxy;
    type ClientHandle = reqwest::Client;

    fn parse_proxy(&self, proxy_url: &str) -> Result<Self::ProxyHandle, ()> {
        if proxy_url.trim().is_empty() {
            return Err(());
        }
        reqwest::Proxy::all(proxy_url).map_err(|_| ())
    }

    fn build_client(&self, proxy: &Self::ProxyHandle, round_budget_ms: u64) -> Result<Self::ClientHandle, ()> {
        reqwest::Client::builder()
            .proxy(proxy.clone())
            .timeout(Duration::from_millis(round_budget_ms))
            .user_agent(super::NEUTRAL_HTTP_PROBE_UA)
            .build()
            .map_err(|_| ())
    }

    async fn send_request(
        &self,
        client: Self::ClientHandle,
        send_budget_ms: u64,
    ) -> Result<HttpProbeResponse, WireError> {
        match tokio::time::timeout(
            Duration::from_millis(send_budget_ms),
            client.get(ANTHROPIC_MODELS_URL).send(),
        )
        .await
        {
            Err(_) => Err(WireError::Timeout),
            Ok(Err(e)) if e.is_timeout() => Err(WireError::Timeout),
            Ok(Err(e)) if e.is_connect() => Err(WireError::Connect(e.to_string())),
            Ok(Err(e)) => Err(WireError::Transport(e.to_string())),
            Ok(Ok(resp)) => Ok(HttpProbeResponse {
                status: resp.status().as_u16(),
                cf_mitigated: header_ascii_str(resp.headers(), "cf-mitigated"),
                server_header: header_ascii_str(resp.headers(), "server").to_ascii_lowercase(),
            }),
        }
    }
}

enum RoundControl {
    Finish {
        value: (bool, bool, String),
        final_reason: &'static str,
        last_real_error: Option<&'static str>,
    },
    Retry {
        reason: &'static str,
        err_label: String,
    },
}

fn classify_http_response(resp: &HttpProbeResponse, attempt: usize) -> (&'static str, RoundControl) {
    let code = resp.status;
    let server_hdr = resp.server_header.to_ascii_lowercase();
    // 无认证访问 /v1/models 正常返回 401；若为 403 且含 Cloudflare 特征则为出口 IP 被拉黑拦截盾
    if code == 403 && (!resp.cf_mitigated.is_empty() || server_hdr.contains("cloudflare")) {
        return (
            "cf_403",
            RoundControl::Finish {
                value: (false, true, format!("CF 403 已拉黑 (HTTP 403, server={server_hdr})")),
                final_reason: "cf_403",
                last_real_error: Some("cf_403"),
            },
        );
    }
    if matches!(code, 401 | 200 | 400 | 404 | 405) {
        return (
            "ok",
            RoundControl::Finish {
                value: (true, false, format!("可达 (TLS 正常 · 无认证响应 HTTP {code} · 非 CF 403)")),
                final_reason: "ok",
                last_real_error: None,
            },
        );
    }
    if code >= 500 {
        if attempt == 0 {
            return (
                "http_server_error",
                RoundControl::Retry {
                    reason: "http_server_error",
                    err_label: format!("临时服务端错误 HTTP {code}"),
                },
            );
        }
        return (
            "http_server_error",
            RoundControl::Finish {
                value: (true, false, format!("响应 HTTP {code}")),
                final_reason: "http_server_error_passthrough",
                last_real_error: Some("http_server_error"),
            },
        );
    }
    if code == 403 {
        return (
            "http_unexpected_status",
            RoundControl::Finish {
                value: (false, false, "请求被拒 (HTTP 403)".into()),
                final_reason: "http_unexpected_status",
                last_real_error: Some("http_unexpected_status"),
            },
        );
    }
    if code == 451 {
        return (
            "http_unavailable_legal",
            RoundControl::Finish {
                value: (false, false, "请求被拒 (HTTP 451)".into()),
                final_reason: "http_unavailable_legal",
                last_real_error: Some("http_unavailable_legal"),
            },
        );
    }
    let reason = match code {
        429 => "http_rate_limited",
        407 => "http_proxy_auth",
        _ => "http_unexpected_status",
    };
    (
        reason,
        RoundControl::Finish {
            value: (true, false, format!("响应 HTTP {code}")),
            final_reason: reason,
            last_real_error: None,
        },
    )
}

fn evaluate_round(
    res: Result<HttpProbeResponse, WireError>,
    attempt: usize,
    capped_by_deadline: bool,
    now_ms: u64,
    req_elapsed_ms: u64,
    send_budget_ms: u64,
    attempts: &mut Vec<AttemptTrace>,
) -> RoundControl {
    match res {
        Ok(resp) => {
            let (round_reason, ctrl) = classify_http_response(&resp, attempt);
            attempts.push(AttemptTrace {
                round: (attempt + 1) as u8,
                budget_ms: send_budget_ms,
                elapsed_ms: req_elapsed_ms,
                reason_code: round_reason,
                http_status: Some(resp.status),
            });
            ctrl
        }
        Err(err) => {
            let (reason, err_label) = match err {
                WireError::Timeout if capped_by_deadline || now_ms >= TOTAL_BUDGET_MS => (
                    "deadline_exhausted",
                    format!("探测 Anthropic API 达总预算截止 ({now_ms}ms/{TOTAL_BUDGET_MS}ms)"),
                ),
                WireError::Timeout => (
                    "round_timeout",
                    format!("探测 Anthropic API 单轮超时 ({req_elapsed_ms}ms/{send_budget_ms}ms)"),
                ),
                WireError::Connect(e) => ("connect_error", format!("连接异常: {e}")),
                WireError::Transport(e) => ("transport_error", format!("连接异常: {e}")),
            };
            attempts.push(AttemptTrace {
                round: (attempt + 1) as u8,
                budget_ms: send_budget_ms,
                elapsed_ms: req_elapsed_ms,
                reason_code: reason,
                http_status: None,
            });
            RoundControl::Retry { reason, err_label }
        }
    }
}

fn build_outcome(
    value: (bool, bool, String),
    attempts: Vec<AttemptTrace>,
    final_reason: &'static str,
    last_real_error: Option<&'static str>,
    logical_elapsed_ms: u64,
    wall_start: Instant,
) -> ApiProbeOutcome {
    let wall_elapsed_ms = wall_start.elapsed().as_millis() as u64;
    ApiProbeOutcome {
        value,
        attempts,
        final_reason,
        last_real_error,
        logical_elapsed_ms,
        wall_elapsed_ms,
        over_budget_skew_ms: wall_elapsed_ms.saturating_sub(TOTAL_BUDGET_MS),
        clock_skew_ms: wall_elapsed_ms.abs_diff(logical_elapsed_ms),
    }
}

async fn wait_retry_backoff<C: ProbeClock>(clock: &C) -> Result<(), &'static str> {
    let rem_before_sleep = TOTAL_BUDGET_MS.saturating_sub(clock.elapsed_ms());
    if rem_before_sleep == 0 {
        return Err("deadline_exhausted");
    }
    if rem_before_sleep < BACKOFF_MS + MIN_REQUEST_BUDGET_MS {
        return Err("budget_insufficient");
    }
    clock.sleep(Duration::from_millis(BACKOFF_MS)).await;
    let rem_after_sleep = TOTAL_BUDGET_MS.saturating_sub(clock.elapsed_ms());
    if rem_after_sleep == 0 {
        return Err("deadline_exhausted");
    }
    if rem_after_sleep < MIN_REQUEST_BUDGET_MS {
        return Err("budget_insufficient");
    }
    Ok(())
}

fn check_round_budget(elapsed_ms: u64) -> Result<(u64, bool), &'static str> {
    if elapsed_ms >= TOTAL_BUDGET_MS {
        return Err("deadline_exhausted");
    }
    let remaining = TOTAL_BUDGET_MS - elapsed_ms;
    if remaining < MIN_REQUEST_BUDGET_MS {
        return Err("budget_insufficient");
    }
    Ok((remaining.min(ROUND_CAP_MS), remaining <= ROUND_CAP_MS))
}

pub(crate) async fn run_probe_with<C: ProbeClock, T: ApiTransport>(
    proxy_url: &str,
    clock: &C,
    transport: &T,
    wall_start: Instant,
) -> ApiProbeOutcome {
    let Ok(proxy) = transport.parse_proxy(proxy_url) else {
        return build_outcome(
            (false, false, "代理配置错误".into()),
            Vec::new(),
            "proxy_config_error",
            Some("proxy_config_error"),
            clock.elapsed_ms(),
            wall_start,
        );
    };

    let mut attempts = Vec::with_capacity(MAX_ATTEMPTS);
    let mut last_err = String::new();
    let mut last_real_error: Option<&'static str> = None;
    let mut final_reason: &'static str = "deadline_exhausted";

    for attempt in 0..MAX_ATTEMPTS {
        let (round_budget_ms, mut capped_by_deadline) = match check_round_budget(clock.elapsed_ms()) {
            Ok(pair) => pair,
            Err(stop_reason) => {
                final_reason = stop_reason;
                break;
            }
        };

        let Ok(client) = transport.build_client(&proxy, round_budget_ms) else {
            return build_outcome(
                (false, false, "客户端初始化失败".into()),
                attempts,
                "client_init_error",
                Some("client_init_error"),
                clock.elapsed_ms(),
                wall_start,
            );
        };

        let rem_send = TOTAL_BUDGET_MS.saturating_sub(clock.elapsed_ms());
        if rem_send == 0 {
            final_reason = "deadline_exhausted";
            break;
        }
        if rem_send < MIN_REQUEST_BUDGET_MS {
            final_reason = "budget_insufficient";
            break;
        }
        let send_budget_ms = round_budget_ms.min(rem_send);
        if rem_send <= ROUND_CAP_MS {
            capped_by_deadline = true;
        }

        let req_start_ms = clock.elapsed_ms();
        let res = transport.send_request(client, send_budget_ms).await;
        let now_ms = clock.elapsed_ms();
        let req_elapsed_ms = now_ms.saturating_sub(req_start_ms);

        match evaluate_round(
            res,
            attempt,
            capped_by_deadline,
            now_ms,
            req_elapsed_ms,
            send_budget_ms,
            &mut attempts,
        ) {
            RoundControl::Finish {
                value,
                final_reason: done_reason,
                last_real_error: done_err,
            } => {
                return build_outcome(
                    value,
                    attempts,
                    done_reason,
                    done_err.or(last_real_error),
                    now_ms,
                    wall_start,
                );
            }
            RoundControl::Retry { reason, err_label } => {
                last_err = err_label;
                last_real_error = Some(reason);
                final_reason = reason;
            }
        }

        if attempt == 0 {
            if let Err(stop_reason) = wait_retry_backoff(clock).await {
                final_reason = stop_reason;
                break;
            }
        }
    }

    let final_now_ms = clock.elapsed_ms();
    if last_err.is_empty() {
        last_err = if final_reason == "budget_insufficient" {
            let rem = TOTAL_BUDGET_MS.saturating_sub(final_now_ms);
            format!("探测 Anthropic API 剩余预算不足 ({rem}ms < {MIN_REQUEST_BUDGET_MS}ms)")
        } else {
            format!("探测 Anthropic API 超时 (总预算 {TOTAL_BUDGET_MS}ms 已耗尽)")
        };
    }

    build_outcome((false, false, last_err), attempts, final_reason, last_real_error, final_now_ms, wall_start)
}

fn emit_probe_log(outcome: &ApiProbeOutcome) {
    let (reachable, cf_blocked, ref label) = outcome.value;
    if reachable && outcome.attempts.len() <= 1 && outcome.final_reason == "ok" {
        return;
    }
    let meta = json!({
        "reason": outcome.final_reason,
        "lastRealError": outcome.last_real_error,
        "reachable": reachable,
        "cfBlocked": cf_blocked,
        "totalBudgetMs": TOTAL_BUDGET_MS,
        "logicalElapsedMs": outcome.logical_elapsed_ms,
        "wallElapsedMs": outcome.wall_elapsed_ms,
        "overBudgetSkewMs": outcome.over_budget_skew_ms,
        "clockSkewMs": outcome.clock_skew_ms,
        "attemptCount": outcome.attempts.len(),
        "attempts": outcome.attempts,
    });
    if !reachable {
        crate::logger::log_failure(
            "preflight",
            "anthropic_api_probe",
            outcome.final_reason,
            Some(outcome.wall_elapsed_ms),
            format!("Anthropic API 探测未通过 [{}]: {label}", outcome.final_reason),
            Some(meta),
        );
    } else {
        crate::logger::log_event(
            "INFO",
            "preflight",
            "anthropic_api_probe",
            Some(outcome.wall_elapsed_ms),
            format!("Anthropic API 探测完成 [{}, rounds={}]: {label}", outcome.final_reason, outcome.attempts.len()),
            Some(meta),
        );
    }
}

/// 生产统一入口：单一单调时钟覆盖全流程，返回 `((reachable, cf_blocked, label), wall_elapsed_ms)`。
pub(super) async fn probe_anthropic_reachability_timed(proxy_url: &str) -> ((bool, bool, String), u64) {
    let wall_start = Instant::now();
    let clock = MonotonicClock { origin: wall_start };
    let outcome = run_probe_with(proxy_url, &clock, &ReqwestProxyTransport, wall_start).await;
    emit_probe_log(&outcome);
    (outcome.value, outcome.wall_elapsed_ms)
}

#[cfg(test)]
#[path = "api_probe_tests.rs"]
mod tests;
