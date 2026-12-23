use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const TEST_PROXY: &str = "http://127.0.0.1:7897";

struct FakeClock {
    now_ms: AtomicU64,
    sleep_lag_ms: AtomicU64,
    sleeps: Mutex<Vec<u64>>,
}

impl FakeClock {
    fn new(initial_ms: u64) -> Arc<Self> {
        Self::with_lag(initial_ms, 0)
    }
    fn with_lag(initial_ms: u64, lag_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: AtomicU64::new(initial_ms),
            sleep_lag_ms: AtomicU64::new(lag_ms),
            sleeps: Mutex::new(Vec::new()),
        })
    }
    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
    fn slept_durations(&self) -> Vec<u64> {
        self.sleeps.lock().expect("sleeps lock").clone()
    }
}

impl ProbeClock for Arc<FakeClock> {
    fn elapsed_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
    async fn sleep(&self, dur: Duration) {
        let ms = dur.as_millis() as u64;
        self.sleeps.lock().expect("sleeps lock").push(ms);
        self.advance(ms + self.sleep_lag_ms.load(Ordering::SeqCst));
    }
}

#[derive(Clone)]
enum ScriptedSend {
    Http { latency_ms: u64, status: u16, cf_mitigated: &'static str, server: &'static str },
    Hang { hang_ms: u64 },
    ConnectErr { latency_ms: u64, msg: &'static str },
}

#[derive(Clone)]
struct ScriptedRound {
    build_advance_ms: u64,
    send: ScriptedSend,
}

impl ScriptedRound {
    fn http(latency_ms: u64, status: u16, cf_mitigated: &'static str, server: &'static str) -> Self {
        Self { build_advance_ms: 0, send: ScriptedSend::Http { latency_ms, status, cf_mitigated, server } }
    }
    fn hang(hang_ms: u64) -> Self {
        Self { build_advance_ms: 0, send: ScriptedSend::Hang { hang_ms } }
    }
    fn connect_err(latency_ms: u64, msg: &'static str) -> Self {
        Self { build_advance_ms: 0, send: ScriptedSend::ConnectErr { latency_ms, msg } }
    }
    fn with_build_delay(mut self, ms: u64) -> Self {
        self.build_advance_ms = ms;
        self
    }
}

struct FakeTransport {
    clock: Arc<FakeClock>,
    rounds: Mutex<VecDeque<ScriptedRound>>,
    built_clients: AtomicUsize,
    sent_requests: AtomicUsize,
}

impl FakeTransport {
    fn new(clock: Arc<FakeClock>, rounds: Vec<ScriptedRound>) -> Self {
        Self {
            clock,
            rounds: Mutex::new(rounds.into()),
            built_clients: AtomicUsize::new(0),
            sent_requests: AtomicUsize::new(0),
        }
    }
    fn sent(&self) -> usize {
        self.sent_requests.load(Ordering::SeqCst)
    }
    fn built(&self) -> usize {
        self.built_clients.load(Ordering::SeqCst)
    }
}

impl ApiTransport for FakeTransport {
    type ProxyHandle = ();
    type ClientHandle = ScriptedSend;

    fn parse_proxy(&self, proxy_url: &str) -> Result<(), ()> {
        ReqwestProxyTransport.parse_proxy(proxy_url).map(|_| ())
    }

    fn build_client(&self, _proxy: &(), _round_budget_ms: u64) -> Result<ScriptedSend, ()> {
        self.built_clients.fetch_add(1, Ordering::SeqCst);
        let step = self.rounds.lock().expect("rounds lock").pop_front().expect("unexpected extra round");
        if step.build_advance_ms > 0 {
            self.clock.advance(step.build_advance_ms);
        }
        Ok(step.send)
    }

    async fn send_request(&self, client: ScriptedSend, send_budget_ms: u64) -> Result<HttpProbeResponse, WireError> {
        self.sent_requests.fetch_add(1, Ordering::SeqCst);
        match client {
            ScriptedSend::Http { latency_ms, status, cf_mitigated, server } => {
                if latency_ms > send_budget_ms {
                    self.clock.advance(send_budget_ms);
                    Err(WireError::Timeout)
                } else {
                    self.clock.advance(latency_ms);
                    Ok(HttpProbeResponse {
                        status,
                        cf_mitigated: cf_mitigated.into(),
                        server_header: server.to_ascii_lowercase(),
                    })
                }
            }
            ScriptedSend::Hang { hang_ms } => {
                self.clock.advance(hang_ms.min(send_budget_ms));
                Err(WireError::Timeout)
            }
            ScriptedSend::ConnectErr { latency_ms, msg } => {
                if latency_ms > send_budget_ms {
                    self.clock.advance(send_budget_ms);
                    Err(WireError::Timeout)
                } else {
                    self.clock.advance(latency_ms);
                    Err(WireError::Connect(msg.into()))
                }
            }
        }
    }
}

async fn run_scripted(
    initial_ms: u64,
    lag_ms: u64,
    rounds: Vec<ScriptedRound>,
) -> (ApiProbeOutcome, Vec<u64>, usize, usize) {
    let clock = FakeClock::with_lag(initial_ms, lag_ms);
    let tx = FakeTransport::new(clock.clone(), rounds);
    let out = run_probe_with(TEST_PROXY, &clock, &tx, Instant::now()).await;
    (out, clock.slept_durations(), tx.built(), tx.sent())
}

#[tokio::test]
async fn first_round_401_succeeds_immediately() {
    let (out, sleeps, _, sent) = run_scripted(0, 0, vec![ScriptedRound::http(180, 401, "", "cloudflare")]).await;
    assert_eq!(sent, 1);
    assert!(sleeps.is_empty());
    assert_eq!((out.final_reason, out.last_real_error, out.attempts.len()), ("ok", None, 1));
    assert_eq!(
        (&out.attempts[0].budget_ms, &out.attempts[0].elapsed_ms, out.attempts[0].reason_code, out.attempts[0].http_status),
        (&ROUND_CAP_MS, &180, "ok", Some(401))
    );
    assert_eq!(out.value, (true, false, "可达 (TLS 正常 · 无认证响应 HTTP 401 · 非 CF 403)".into()));
}

#[tokio::test]
async fn peak_jitter_2900ms_succeeds_without_false_timeout() {
    let (out, sleeps, _, sent) = run_scripted(0, 0, vec![ScriptedRound::http(2900, 401, "", "cloudflare")]).await;
    assert_eq!((sent, sleeps.is_empty(), out.final_reason, out.value.0), (1, true, "ok", true));
}

#[tokio::test]
async fn first_round_timeout_then_second_round_succeeds_within_budget() {
    let rounds = vec![ScriptedRound::hang(5000), ScriptedRound::http(320, 401, "", "cloudflare")];
    let (out, sleeps, _, sent) = run_scripted(0, 0, rounds).await;
    assert_eq!((sent, sleeps), (2, vec![BACKOFF_MS]));
    assert_eq!(out.attempts.len(), 2);
    let r2_cap = (TOTAL_BUDGET_MS - ROUND_CAP_MS - BACKOFF_MS).min(ROUND_CAP_MS);
    assert_eq!((out.attempts[0].budget_ms, out.attempts[0].elapsed_ms, out.attempts[0].reason_code), (ROUND_CAP_MS, ROUND_CAP_MS, "round_timeout"));
    assert_eq!((out.attempts[1].budget_ms, out.attempts[1].elapsed_ms, out.attempts[1].reason_code), (r2_cap, 320, "ok"));
    assert_eq!((out.final_reason, out.logical_elapsed_ms, out.value.0), ("ok", ROUND_CAP_MS + BACKOFF_MS + 320, true));
}

#[tokio::test]
async fn continuous_timeouts_distinguish_round_timeout_and_deadline_exhausted() {
    let rounds = vec![ScriptedRound::hang(5000), ScriptedRound::hang(5000), ScriptedRound::http(50, 401, "", "")];
    let (out, sleeps, _, sent) = run_scripted(0, 0, rounds).await;
    assert_eq!((sent, sleeps, out.attempts.len()), (2, vec![BACKOFF_MS], 2));
    assert_eq!((out.attempts[0].reason_code, out.attempts[0].budget_ms), ("round_timeout", ROUND_CAP_MS));
    let r2_budget = (TOTAL_BUDGET_MS - ROUND_CAP_MS - BACKOFF_MS).min(ROUND_CAP_MS);
    assert_eq!(out.attempts[1].budget_ms, r2_budget);
    assert!(!out.value.0);
}

#[tokio::test]
async fn clock_advance_leaving_550ms_skips_backoff_and_second_request() {
    // 场景 A：入口调度延迟已推进 TOTAL_BUDGET_MS - 1000ms，首轮请求耗时 450ms 连接失败，剩 550ms (< 250 + 400)
    let entry_a = TOTAL_BUDGET_MS - 1000;
    let rounds_a = vec![ScriptedRound::connect_err(450, "proxy handshake reset"), ScriptedRound::http(100, 401, "", "")];
    let (out_a, sleeps_a, _, sent_a) = run_scripted(entry_a, 0, rounds_a).await;
    assert_eq!((sent_a, sleeps_a.is_empty(), out_a.logical_elapsed_ms), (1, true, TOTAL_BUDGET_MS - 550));
    assert_eq!((out_a.final_reason, out_a.last_real_error, out_a.value.0), ("budget_insufficient", Some("connect_error"), false));

    // 场景 B：客户端初始化推进 TOTAL_BUDGET_MS - 2350ms，首轮请求耗时 1800ms 返回 502，剩 550ms
    let rounds_b = vec![
        ScriptedRound::http(1800, 502, "", "cloudflare").with_build_delay(TOTAL_BUDGET_MS - 2350),
        ScriptedRound::http(100, 401, "", ""),
    ];
    let (out_b, sleeps_b, _, sent_b) = run_scripted(0, 0, rounds_b).await;
    assert_eq!((sent_b, sleeps_b.is_empty(), out_b.logical_elapsed_ms), (1, true, TOTAL_BUDGET_MS - 550));
    assert_eq!((out_b.final_reason, out_b.last_real_error), ("budget_insufficient", Some("http_server_error")));
    assert_eq!(out_b.value, (false, false, "临时服务端错误 HTTP 502".into()));
}

#[tokio::test]
async fn backoff_wakeup_lag_threshold_399ms_vs_400ms() {
    // ① 唤醒延迟导致唤醒后仅剩 399ms (< 400ms) → 绝不发第 2 轮
    let lag_399 = TOTAL_BUDGET_MS - 1000 - BACKOFF_MS - 399;
    let rounds_399 = vec![ScriptedRound::connect_err(1000, "eof"), ScriptedRound::http(100, 401, "", "")];
    let (out_399, sleeps_399, _, sent_399) = run_scripted(0, lag_399, rounds_399).await;
    assert_eq!((sleeps_399, sent_399), (vec![BACKOFF_MS], 1));
    assert_eq!((out_399.final_reason, out_399.last_real_error, out_399.value.0), ("budget_insufficient", Some("connect_error"), false));

    // ② 唤醒后恰好剩 400ms (== MIN_REQUEST_BUDGET_MS) → 允许发起且预算为 400ms
    let lag_400 = TOTAL_BUDGET_MS - 1000 - BACKOFF_MS - 400;
    let rounds_400 = vec![ScriptedRound::connect_err(1000, "eof"), ScriptedRound::http(220, 401, "", "cloudflare")];
    let (out_400, _, _, sent_400) = run_scripted(0, lag_400, rounds_400).await;
    assert_eq!((sent_400, out_400.attempts[1].budget_ms, out_400.final_reason, out_400.value.0), (2, 400, "ok", true));
}

#[tokio::test]
async fn no_request_issued_after_logical_deadline_even_on_entry_or_post_client_build() {
    // ① 进入时已达 TOTAL_BUDGET_MS 截止时间
    let (out_entry, _, built_e, sent_e) = run_scripted(TOTAL_BUDGET_MS, 0, vec![ScriptedRound::http(10, 401, "", "")]).await;
    assert_eq!((built_e, sent_e, out_entry.final_reason, out_entry.value.0), (0, 0, "deadline_exhausted", false));

    // ② 进入时 0ms，但客户端创建耗时推进至 TOTAL_BUDGET_MS 截止时间
    let (out_post, _, built_p, sent_p) =
        run_scripted(0, 0, vec![ScriptedRound::http(10, 401, "", "").with_build_delay(TOTAL_BUDGET_MS)]).await;
    assert_eq!((built_p, sent_p, out_post.final_reason, out_post.value.0), (1, 0, "deadline_exhausted", false));

    // ③ 客户端构建耗时后剩 399ms (< 400ms MIN_REQUEST_BUDGET_MS)：停止发请求并记 budget_insufficient
    let (out_399, _, built_399, sent_399) = run_scripted(
        0,
        0,
        vec![ScriptedRound::http(10, 401, "", "").with_build_delay(TOTAL_BUDGET_MS - 399)],
    )
    .await;
    assert_eq!(
        (built_399, sent_399, out_399.final_reason, out_399.value.0),
        (1, 0, "budget_insufficient", false)
    );

    // ④ 客户端构建耗时后恰好剩 400ms (== MIN_REQUEST_BUDGET_MS)：正常发送请求且本轮预算 400ms
    let (out_400, _, built_400, sent_400) = run_scripted(
        0,
        0,
        vec![ScriptedRound::http(180, 401, "", "cloudflare").with_build_delay(TOTAL_BUDGET_MS - 400)],
    )
    .await;
    assert_eq!(
        (built_400, sent_400, out_400.attempts[0].budget_ms, out_400.final_reason, out_400.value.0),
        (1, 1, 400, "ok", true)
    );
}

#[tokio::test]
async fn connection_failures_retry_within_budget_and_report_connect_error() {
    let rounds = vec![ScriptedRound::connect_err(300, "connection refused"), ScriptedRound::connect_err(350, "tunnel reset")];
    let (out, sleeps, _, sent) = run_scripted(0, 0, rounds).await;
    assert_eq!((sent, sleeps, out.attempts.len()), (2, vec![250], 2));
    assert_eq!((out.attempts[0].reason_code, out.attempts[0].http_status), ("connect_error", None));
    assert_eq!((out.attempts[1].reason_code, out.attempts[1].http_status), ("connect_error", None));
    assert_eq!((out.final_reason, out.last_real_error), ("connect_error", Some("connect_error")));
    assert_eq!(out.value, (false, false, "连接异常: tunnel reset".into()));
}

#[tokio::test]
async fn http_status_regression_preserves_original_verdicts_and_separates_attributions() {
    let cases = [
        (401, "", "cloudflare", (true, false, "可达 (TLS 正常 · 无认证响应 HTTP 401 · 非 CF 403)"), "ok"),
        (200, "", "cloudflare", (true, false, "可达 (TLS 正常 · 无认证响应 HTTP 200 · 非 CF 403)"), "ok"),
        (403, "challenge", "nginx", (false, true, "CF 403 已拉黑 (HTTP 403, server=nginx)"), "cf_403"),
        (403, "", "Cloudflare", (false, true, "CF 403 已拉黑 (HTTP 403, server=cloudflare)"), "cf_403"),
        (403, "", "Envoy", (false, false, "请求被拒 (HTTP 403)"), "http_unexpected_status"),
        (407, "", "squid", (true, false, "响应 HTTP 407"), "http_proxy_auth"),
        (429, "", "cloudflare", (true, false, "响应 HTTP 429"), "http_rate_limited"),
        (451, "", "cloudflare", (false, false, "请求被拒 (HTTP 451)"), "http_unavailable_legal"),
    ];
    for (code, cf_mit, srv, expected_val, expected_reason) in cases {
        let (out, _, _, sent) = run_scripted(0, 0, vec![ScriptedRound::http(120, code, cf_mit, srv)]).await;
        assert_eq!(sent, 1, "status {code} should not retry");
        assert_eq!(out.value, (expected_val.0, expected_val.1, expected_val.2.into()));
        assert_eq!(out.final_reason, expected_reason);
        assert_ne!(out.final_reason, "connect_error");
        // node_geo 必须项硬底线：未归类 403 与 451 均不得通过，且提示写明请求被拒而非超时
        if matches!(code, 403 | 451) && !out.value.1 {
            assert!(!out.value.0, "HTTP {code} 不得判为可达放行 node_geo");
            assert!(out.value.2.contains("请求被拒") && !out.value.2.contains("超时"));
        }
    }

    // 502 -> 503 两轮服务端错误回归：保持原代码返回语义并标记 http_server_error_passthrough
    let rounds_5xx = vec![ScriptedRound::http(150, 502, "", "cloudflare"), ScriptedRound::http(160, 503, "", "cloudflare")];
    let (out_5xx, sleeps_5xx, _, sent_5xx) = run_scripted(0, 0, rounds_5xx).await;
    assert_eq!((sent_5xx, sleeps_5xx), (2, vec![250]));
    assert_eq!((out_5xx.attempts[0].reason_code, out_5xx.attempts[1].reason_code), ("http_server_error", "http_server_error"));
    assert_eq!(out_5xx.final_reason, "http_server_error_passthrough");
    assert_ne!(out_5xx.final_reason, "connect_error");
    assert_eq!(out_5xx.value, (true, false, "响应 HTTP 503".into()));
}

#[tokio::test]
async fn invalid_proxy_url_fails_closed_without_direct_connection() {
    for bad_proxy in ["", "   ", "://invalid-proxy-url", "http://[::1"] {
        let clock = FakeClock::new(0);
        let tx = FakeTransport::new(clock.clone(), Vec::new());
        let out = run_probe_with(bad_proxy, &clock, &tx, Instant::now()).await;
        assert_eq!((tx.built(), tx.sent(), out.attempts.is_empty(), out.final_reason), (0, 0, true, "proxy_config_error"));
        assert_eq!(out.value, (false, false, "代理配置错误".into()));

        let prod_out = run_probe_with(bad_proxy, &clock, &ReqwestProxyTransport, Instant::now()).await;
        assert_eq!((prod_out.final_reason, prod_out.value), ("proxy_config_error", (false, false, "代理配置错误".into())));
    }
}
