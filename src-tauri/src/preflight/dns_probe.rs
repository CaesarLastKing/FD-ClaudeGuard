//! DNS 防泄漏（Fake-IP）逐域名探测与复测重试：保留逐域 outcome、细分 reasonCode 与耗时，
//! 禁止把超时与失败合并成空列表（AGENTS.md 第 5 节）；修复证据经 `tokio::task_local!` 严格隔离在单次修复作用域内。

use crate::mihomo::MihomoEndpoint;
use serde_json::{json, Value};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 三个必须落入 Fake-IP 网段的核心域（顺序固定：首项用于摘要展示）
pub(crate) const CORE_DOMAINS: [&str; 3] = ["claude.ai", "api.anthropic.com", "console.anthropic.com"];
const SINGLE_TIMEOUT_MS: u64 = 3000;
const SINGLE_TRANSIENT_RECHECK_DELAY_MS: u64 = 250;
const SINGLE_TRANSIENT_RECHECK_TIMEOUT_MS: u64 = 1500;
const RETRY_TIMEOUT_MS: u64 = 2000;
const RETRY_INTERVAL_MS: u64 = 1000;
const RETRY_BUDGET_MS: u64 = 8000;

static NEXT_DNS_FIX_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_attempt_id() -> String {
    format!("dnsfix-{}", NEXT_DNS_FIX_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// 单次修复调用作用域内的 DNS 修复状态（微秒级短临界区读写，严禁跨 `.await` 持锁）
#[derive(Debug, Default)]
pub(crate) struct DnsFixScopeState {
    pub entry: &'static str,
    pub active_attempt_id: Option<String>,
    pub armed_attempt_id: Option<String>,
    pub dns_action_attempted: bool,
    pub dns_action_ok: Option<bool>,
    pub recheck_rounds: u32,
    pub recheck_probes: Option<Vec<DomainProbe>>,
    pub resolution: Option<&'static str>,
    pub one_click_attempted_ids: Vec<String>,
    pub one_click_action_ok_ids: Vec<String>,
}

/// 退出修复作用域时冻结并完成遥测强脱敏的报告（不含本地 `attemptId`，预留批次 A2/A3 字段）
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub(crate) struct FrozenDnsFixReport {
    pub dns_action_attempted: bool,
    pub dns_action_ok: Option<bool>,
    pub resolution: Option<&'static str>,
    pub recheck_rounds: u32,
    pub telemetry_dns_probe: Option<Value>,
    pub one_click_attempted_ids: Vec<String>,
    pub one_click_action_ok_ids: Vec<String>,
}

tokio::task_local! { static DNS_FIX_SCOPE: Arc<Mutex<DnsFixScopeState>>; }

fn with_scope<R>(f: impl FnOnce(&mut DnsFixScopeState) -> R) -> Option<R> {
    DNS_FIX_SCOPE
        .try_with(|cell| f(&mut cell.lock().unwrap_or_else(|e| e.into_inner())))
        .ok()
}

/// DNS 修复生命周期事件（用于状态机纯函数终态归因，严禁依赖 `Drop` 写出结论）
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsFixLifecycleEvent {
    Pending, ActionFailed, RecheckFailed,
    Recovered { all_three_passed: bool }, ProcessStop, Heartbeat,
}

/// 纯函数：根据修复生命周期事件流判定终态；已知失败不被 `ProcessStop`/`Heartbeat` 覆盖，不完整三域绝不判 `recovered`
pub(crate) fn classify_dns_fix_lifecycle(events: &[DnsFixLifecycleEvent]) -> &'static str {
    use DnsFixLifecycleEvent::*;
    if events.contains(&ActionFailed) {
        "action_failed"
    } else if events.iter().any(|e| matches!(e, RecheckFailed | Recovered { all_three_passed: false })) {
        "recheck_failed"
    } else if events.contains(&Recovered { all_three_passed: true }) {
        "recovered"
    } else if events.contains(&Pending) {
        "pending_verification"
    } else {
        "not_attempted"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsOutcome {
    Ok(Vec<IpAddr>), Timeout, Error(String), RealIp(Vec<IpAddr>), RealIpv6(Vec<IpAddr>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RawLookup { Ips(Vec<IpAddr>), TimedOut, Failed(String) }
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainProbe { pub host: &'static str, pub outcome: DnsOutcome, pub ms: u64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryDecision { Pass, Retry, Exhausted }

fn is_real_v6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified())
}

/// 纯函数：把成功返回的 IP 列表分类（Fail-Closed：有真实 IPv6 或无 Fake-IP 一律不通过）
pub(crate) fn classify_ips(ips: &[IpAddr]) -> DnsOutcome {
    if ips.is_empty() {
        DnsOutcome::Error("empty_answer".into())
    } else if ips.iter().any(is_real_v6) {
        DnsOutcome::RealIpv6(ips.to_vec())
    } else if ips.iter().any(|ip| matches!(ip, IpAddr::V4(v4) if super::is_fake_ip_v4(*v4))) {
        DnsOutcome::Ok(ips.to_vec())
    } else {
        DnsOutcome::RealIp(ips.to_vec())
    }
}

/// 纯函数：原始查询结果 → 探测分类
pub(crate) fn classify_raw(raw: RawLookup) -> DnsOutcome {
    match raw {
        RawLookup::Ips(ips) => classify_ips(&ips),
        RawLookup::TimedOut => DnsOutcome::Timeout,
        RawLookup::Failed(text) => DnsOutcome::Error(text),
    }
}

/// 纯函数：Windows DnsQuery_W 状态码 → 原始结果（1460/258/10060 视为超时）
pub(crate) fn raw_from_win_status(code: u32) -> RawLookup {
    let label = match code {
        1460 | 258 | 10060 => return RawLookup::TimedOut,
        9002 => "server_failure",
        9003 => "name_error",
        9005 => "refused",
        9501 | 9701 => "no_records",
        _ => "dns_error",
    };
    RawLookup::Failed(format!("{label}(code={code})"))
}

/// 纯函数：合并绕缓存 A 记录查询与 getaddrinfo 查询（A 取绕缓存，AAAA 取 getaddrinfo，失败回退）
pub(crate) fn merge_fresh_and_gai(fresh: RawLookup, gai: RawLookup) -> RawLookup {
    match (fresh, gai) {
        (RawLookup::Ips(a), RawLookup::Ips(b)) if !a.is_empty() => {
            let mut out: Vec<IpAddr> = a.into_iter().filter(|ip| ip.is_ipv4()).collect();
            out.extend(b.into_iter().filter(|ip| ip.is_ipv6()));
            RawLookup::Ips(out)
        }
        (RawLookup::Ips(a), _) if !a.is_empty() => RawLookup::Ips(a),
        (_, ok @ RawLookup::Ips(_)) => ok,
        (f, _) => f,
    }
}

/// 纯函数：复测重试判定（任一轮全通过即 Pass；预算不足下一轮则 Exhausted）
pub(crate) fn retry_decision(all_pass: bool, elapsed_ms: u64, interval_ms: u64, budget_ms: u64) -> RetryDecision {
    if all_pass {
        RetryDecision::Pass
    } else if elapsed_ms.saturating_add(interval_ms) >= budget_ms {
        RetryDecision::Exhausted
    } else {
        RetryDecision::Retry
    }
}

impl DnsOutcome {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Ok(_) => "ok",
            Self::Timeout => "timeout",
            Self::Error(_) => "error",
            Self::RealIp(_) => "real_ip",
            Self::RealIpv6(_) => "real_ipv6",
        }
    }
    /// 细分稳定原因码，供逐轮探测日志、终态归因与出站遥测统一消费
    pub(crate) fn reason_code(&self) -> &'static str {
        match self {
            Self::Ok(_) => "ok",
            Self::Timeout => "timeout",
            Self::RealIp(_) => "real_ip",
            Self::RealIpv6(_) => "real_ipv6",
            Self::Error(s) if s == "empty_answer" => "empty_answer",
            Self::Error(s) if s.starts_with("server_failure") => "server_failure",
            Self::Error(s) if s.starts_with("name_error") => "name_error",
            Self::Error(s) if s.starts_with("refused") => "refused",
            Self::Error(s) if s.starts_with("no_records") => "no_records",
            Self::Error(s) if s.starts_with("os_error") => "os_error",
            Self::Error(s) if s.starts_with("join_error") => "join_error",
            Self::Error(_) => "dns_error",
        }
    }
    pub(crate) fn is_pass(&self) -> bool {
        matches!(self, Self::Ok(_))
    }
}

fn ips_preview(ips: &[IpAddr]) -> String {
    ips.iter().take(2).map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ")
}

impl DomainProbe {
    pub(crate) fn preview(&self) -> String {
        match &self.outcome {
            DnsOutcome::Ok(ips) => ips_preview(ips),
            DnsOutcome::Timeout => format!("解析超时({}ms)", self.ms),
            DnsOutcome::Error(e) => format!("系统解析错误({e})"),
            DnsOutcome::RealIp(ips) => format!("返回真实 IP {}", ips_preview(ips)),
            DnsOutcome::RealIpv6(ips) => format!("返回真实 IPv6 {}", ips_preview(ips)),
        }
    }
    pub(crate) fn first_fake_v4(&self) -> Option<Ipv4Addr> {
        match &self.outcome {
            DnsOutcome::Ok(ips) => ips.iter().find_map(|ip| match ip {
                IpAddr::V4(v4) if super::is_fake_ip_v4(*v4) => Some(*v4),
                _ => None,
            }),
            _ => None,
        }
    }
    fn to_json(&self) -> Value {
        json!({ "host": self.host, "outcome": self.outcome.code(), "reasonCode": self.outcome.reason_code(), "ms": self.ms, "detail": self.preview() })
    }
}

/// 检查探针结果是否恰好包含 `CORE_DOMAINS` 全部 3 个不同指定域（每域唯一一条本轮记录）
pub(crate) fn has_all_three_core_domains(probes: &[DomainProbe]) -> bool {
    probes.len() == CORE_DOMAINS.len()
        && CORE_DOMAINS.iter().all(|expected| probes.iter().filter(|p| p.host == *expected).count() == 1)
}

/// 完整通过要求 `CORE_DOMAINS` 三个指定域均有本轮唯一合格结果；缺域、空数组或重复域充数均返回 `false`
pub(crate) fn all_passed(probes: &[DomainProbe]) -> bool {
    has_all_three_core_domains(probes) && probes.iter().all(|p| p.outcome.is_pass())
}

pub(crate) fn failed_hosts_text(probes: &[DomainProbe]) -> String {
    probes.iter().filter(|p| !p.outcome.is_pass()).map(|p| format!("{} -> {}", p.host, p.preview())).collect::<Vec<_>>().join("；")
}

pub(crate) fn reason_category_text(probes: &[DomainProbe]) -> String {
    let parts: Vec<String> = [("timeout", "超时"), ("error", "系统错误码"), ("real_ip", "返回真实 IP"), ("real_ipv6", "返回真实 IPv6")]
        .iter()
        .filter_map(|(c, label)| match probes.iter().filter(|p| p.outcome.code() == *c).count() {
            0 => None,
            n => Some(format!("{label}×{n}")),
        })
        .collect();
    format!("原因类别：{}", parts.join("，"))
}

pub(crate) fn evidence_lines(probes: &[DomainProbe]) -> String {
    probes
        .iter()
        .map(|p| {
            let tag = match &p.outcome {
                DnsOutcome::Ok(_) => "Fake-IP OK",
                DnsOutcome::RealIpv6(_) => "IPv6 AAAA LEAK",
                _ => "NOT MATCHED",
            };
            format!("Real DNS Probe ({}): {} [{tag}] outcome={} ms={}", p.host, p.preview(), p.outcome.code(), p.ms)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// 纯函数：把探针行排到 evidence 最前，避免遥测截断丢掉探针结果
pub(crate) fn probe_lines_first(evidence: &str) -> String {
    let (probe, rest): (Vec<&str>, Vec<&str>) = evidence.lines().partition(|l| l.starts_with("Real DNS Probe"));
    probe.into_iter().chain(rest).collect::<Vec<_>>().join("\n")
}

async fn lookup_gai(host: &str, timeout: Duration) -> RawLookup {
    match tokio::time::timeout(timeout, tokio::net::lookup_host(format!("{host}:443"))).await {
        Err(_) => RawLookup::TimedOut,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => RawLookup::TimedOut,
        Ok(Err(e)) => {
            let text: String = e.to_string().chars().take(80).collect();
            RawLookup::Failed(format!("os_error({}:{:?}) {text}", e.raw_os_error().unwrap_or(-1), e.kind()))
        }
        Ok(Ok(it)) => RawLookup::Ips(it.map(|sa| sa.ip()).collect()),
    }
}

#[cfg(windows)]
fn fresh_a_blocking(host: &str) -> RawLookup {
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DnsSectionAnswer, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_NO_HOSTS_FILE,
        DNS_RECORDA, DNS_TYPE_A,
    };
    let wide: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
    let mut head: *mut DNS_RECORDA = null_mut();
    let status = unsafe {
        DnsQuery_W(wide.as_ptr(), DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE, null_mut(), &mut head, null_mut())
    };
    if status != 0 {
        return raw_from_win_status(status as u32);
    }
    let (mut ips, mut cur) = (Vec::new(), head);
    while !cur.is_null() {
        unsafe {
            let rec = &*cur;
            if rec.Flags.DW & 0x3 == DnsSectionAnswer as u32 && rec.wType == DNS_TYPE_A {
                ips.push(IpAddr::V4(Ipv4Addr::from(rec.Data.A.IpAddress.to_ne_bytes())));
            }
            cur = rec.pNext;
        }
    }
    if !head.is_null() {
        unsafe { DnsFree(head as _, DnsFreeRecordList) };
    }
    RawLookup::Ips(ips)
}

#[cfg(windows)]
async fn lookup_fresh_a(host: &str, timeout: Duration) -> RawLookup {
    let h = host.to_string();
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(move || fresh_a_blocking(&h))).await {
        Err(_) => RawLookup::TimedOut,
        Ok(Err(e)) => RawLookup::Failed(format!("join_error({e})")),
        Ok(Ok(raw)) => raw,
    }
}

async fn probe_domain(host: &'static str, timeout: Duration) -> DomainProbe {
    let t0 = Instant::now();
    #[cfg(windows)]
    let raw = {
        let (fresh, gai) = tokio::join!(lookup_fresh_a(host, timeout), lookup_gai(host, timeout));
        merge_fresh_and_gai(fresh, gai)
    };
    #[cfg(not(windows))]
    let raw = lookup_gai(host, timeout).await;
    DomainProbe { host, outcome: classify_raw(raw), ms: t0.elapsed().as_millis() as u64 }
}

async fn probe_round(timeout_ms: u64) -> Vec<DomainProbe> {
    let t = Duration::from_millis(timeout_ms);
    let (a, b, c) = tokio::join!(probe_domain(CORE_DOMAINS[0], t), probe_domain(CORE_DOMAINS[1], t), probe_domain(CORE_DOMAINS[2], t));
    vec![a, b, c]
}

fn sanitized_probes_json(probes: &[DomainProbe]) -> Value {
    crate::maintenance::sanitize_json_value_for_telemetry(Value::Array(probes.iter().map(DomainProbe::to_json).collect()))
}

fn freeze_scope_report(state: &DnsFixScopeState) -> FrozenDnsFixReport {
    let telemetry_dns_probe = state.recheck_probes.as_deref().filter(|p| has_all_three_core_domains(p)).map(sanitized_probes_json);
    FrozenDnsFixReport {
        dns_action_attempted: state.dns_action_attempted,
        dns_action_ok: state.dns_action_ok,
        resolution: state.resolution,
        recheck_rounds: state.recheck_rounds,
        telemetry_dns_probe,
        one_click_attempted_ids: state.one_click_attempted_ids.clone(),
        one_click_action_ok_ids: state.one_click_action_ok_ids.clone(),
    }
}

/// 在独立的 `task_local` 修复作用域内执行业务 future，退出前在作用域内冻结并脱敏证据报告（天然支持嵌套子作用域栈式隔离）
pub(crate) async fn run_in_fix_scope<F, T>(entry: &'static str, fut: F) -> (T, FrozenDnsFixReport)
where
    F: Future<Output = T>,
{
    let state = Arc::new(Mutex::new(DnsFixScopeState { entry, ..Default::default() }));
    let output = DNS_FIX_SCOPE.scope(state.clone(), fut).await;
    let report = freeze_scope_report(&state.lock().unwrap_or_else(|e| e.into_inner()));
    (output, report)
}

/// 供一键修复分支登记单条子项实际尝试与动作结果（无作用域时安全 no-op）
#[allow(dead_code)]
pub(crate) fn record_one_click_attempt(item_id: &str, action_ok: bool) {
    with_scope(|st| {
        if !st.one_click_attempted_ids.iter().any(|x| x == item_id) {
            st.one_click_attempted_ids.push(item_id.to_string());
        }
        if action_ok {
            if !st.one_click_action_ok_ids.iter().any(|x| x == item_id) {
                st.one_click_action_ok_ids.push(item_id.to_string());
            }
        } else {
            st.one_click_action_ok_ids.retain(|x| x != item_id);
        }
    });
}

fn ensure_attempt_id(st: &mut DnsFixScopeState) -> String {
    st.active_attempt_id.clone().unwrap_or_else(|| {
        let fresh = next_attempt_id();
        st.active_attempt_id = Some(fresh.clone());
        fresh
    })
}

/// 标记当前作用域开始一次新的 DNS 修复动作（清空历史复测结果，严禁用上一轮结果兜底）
#[allow(dead_code)]
pub(crate) fn begin_dns_fix_action() {
    with_scope(|st| {
        st.active_attempt_id = Some(next_attempt_id());
        (st.dns_action_attempted, st.dns_action_ok, st.armed_attempt_id) = (true, None, None);
        (st.recheck_rounds, st.recheck_probes, st.resolution) = (0, None, None);
    });
}

/// 标记 DNS 修复动作成功并置位一次性复测窗口，立即写本地待验证起始日志（无作用域时安全 no-op）
pub(crate) fn mark_dns_action_succeeded() {
    let pending_ctx = with_scope(|st| {
        let id = ensure_attempt_id(st);
        (st.dns_action_attempted, st.dns_action_ok, st.armed_attempt_id) = (true, Some(true), Some(id.clone()));
        (st.recheck_rounds, st.recheck_probes, st.resolution) = (0, None, None);
        (id, st.entry)
    });
    if let Some((id, entry)) = pending_ctx {
        let msg = format!("DNS 修复动作已完成，等待复测验证 (entry={entry}, attemptId={id})");
        let data = json!({ "entry": entry, "attemptId": id, "status": "pending_verification" });
        crate::logger::log_event("INFO", "preflight", "dns_fix_pending", None, msg, Some(data));
    }
}

/// 标记 DNS 修复动作失败（清空复测窗口与历史探针，立即写本地 `action_failed` 终态日志）
#[allow(dead_code)]
pub(crate) fn mark_dns_action_failed(reason: &str) {
    let fail_ctx = with_scope(|st| {
        let id = ensure_attempt_id(st);
        (st.dns_action_attempted, st.dns_action_ok, st.armed_attempt_id) = (true, Some(false), None);
        (st.recheck_rounds, st.recheck_probes, st.resolution) = (0, None, Some("action_failed"));
        (id, st.entry)
    });
    if let Some((id, entry)) = fail_ctx {
        let clean = crate::maintenance::sanitize_sensitive_text(reason);
        let msg = format!("DNS 修复动作失败 (entry={entry}, attemptId={id}): {clean}");
        let data = json!({ "entry": entry, "attemptId": id, "resolution": "action_failed", "reason": clean });
        crate::logger::log_failure("preflight", "dns_fix_outcome", "action_failed", None, msg, Some(data));
    }
}

/// 兼容桥接：修复流程成功重载后调用，委托给 `mark_dns_action_succeeded` 在当前 `task_local` 作用域内置位
pub(crate) fn arm_post_fix_window() {
    mark_dns_action_succeeded();
}

/// 单调时钟与睡眠注入接口，供离线确定性测试验证 8 秒预算约束与调度延迟
pub(crate) trait ProbeClock: Sync {
    fn elapsed_ms(&self) -> u64;
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + Send;
}

struct RealProbeClock {
    started: Instant,
}
impl ProbeClock for RealProbeClock {
    fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(dur)
    }
}

fn log_round(round: u32, mode: &str, probes: &[DomainProbe], round_ms: u64) {
    let passed = all_passed(probes);
    let msg = if passed {
        format!("DNS 探测第 {round} 轮（{mode}）三域全落 Fake-IP")
    } else {
        format!("DNS 探测第 {round} 轮（{mode}）未通过: {}", crate::maintenance::sanitize_sensitive_text(&failed_hosts_text(probes)))
    };
    let data = json!({ "round": round, "mode": mode, "passed": passed, "probes": sanitized_probes_json(probes) });
    crate::logger::log_event(if passed { "INFO" } else { "WARN" }, "preflight", "dns_probe_round", Some(round_ms), msg, Some(data));
}

fn log_exhausted(round: u32, elapsed_ms: u64, probes: &[DomainProbe]) {
    let clean_failed = crate::maintenance::sanitize_sensitive_text(&failed_hosts_text(probes));
    let msg = format!("DNS 复测 {round} 轮仍未全部落入 Fake-IP: {clean_failed}");
    crate::logger::log_failure("preflight", "dns_probe_exhausted", "retry_exhausted", Some(elapsed_ms), msg, None);
}

fn log_recheck_outcome(entry: &'static str, attempt_id: &str, resolution: &'static str, round: u32, probes: &[DomainProbe], total_ms: u64) {
    let reasons: Vec<Value> = probes.iter().map(|p| json!({ "host": p.host, "reasonCode": p.outcome.reason_code(), "ms": p.ms })).collect();
    let payload = json!({ "entry": entry, "attemptId": attempt_id, "resolution": resolution, "rounds": round, "reasons": reasons, "probes": sanitized_probes_json(probes) });
    if resolution == "recovered" {
        let msg = format!("DNS 修复复测通过 (entry={entry}, attemptId={attempt_id}, rounds={round})");
        crate::logger::log_event("INFO", "preflight", "dns_fix_outcome", Some(total_ms), msg, Some(payload));
    } else {
        let clean_failed = crate::maintenance::sanitize_sensitive_text(&failed_hosts_text(probes));
        let msg = format!("DNS 修复复测未通过 (entry={entry}, attemptId={attempt_id}, rounds={round}): {clean_failed}");
        crate::logger::log_failure("preflight", "dns_fix_outcome", "recheck_failed", Some(total_ms), msg, Some(payload));
    }
}

async fn run_post_fix_recheck_loop<C, L, Fut>(clock: &C, mut lookup_round: L, attempt_id: String, entry: &'static str) -> Vec<DomainProbe>
where C: ProbeClock, L: FnMut(u64) -> Fut, Fut: Future<Output = Vec<DomainProbe>> {
    let (mut round, mut last_probes) = (0u32, Vec::new());
    let resolution = loop {
        let elapsed = clock.elapsed_ms();
        let rem = RETRY_BUDGET_MS.saturating_sub(elapsed);
        if rem == 0 && round > 0 {
            log_exhausted(round, elapsed, &last_probes);
            break classify_dns_fix_lifecycle(&[DnsFixLifecycleEvent::Pending, DnsFixLifecycleEvent::RecheckFailed]);
        }
        round += 1;
        let probes = lookup_round(RETRY_TIMEOUT_MS.min(rem.max(1))).await;
        let elapsed_after = clock.elapsed_ms();
        log_round(round, "post_fix_retry", &probes, elapsed_after.saturating_sub(elapsed));
        let three_passed = all_passed(&probes);
        last_probes = probes;
        if three_passed {
            break classify_dns_fix_lifecycle(&[DnsFixLifecycleEvent::Pending, DnsFixLifecycleEvent::Recovered { all_three_passed: true }]);
        }
        if matches!(retry_decision(false, elapsed_after, RETRY_INTERVAL_MS, RETRY_BUDGET_MS), RetryDecision::Exhausted) {
            log_exhausted(round, elapsed_after, &last_probes);
            break classify_dns_fix_lifecycle(&[DnsFixLifecycleEvent::Pending, DnsFixLifecycleEvent::RecheckFailed]);
        }
        clock.sleep(Duration::from_millis(RETRY_INTERVAL_MS)).await;
    };
    with_scope(|st| {
        if st.active_attempt_id.as_deref() == Some(attempt_id.as_str()) {
            (st.recheck_rounds, st.recheck_probes, st.resolution) = (round, Some(last_probes.clone()), Some(resolution));
        }
    });
    log_recheck_outcome(entry, &attempt_id, resolution, round, &last_probes, clock.elapsed_ms());
    last_probes
}

/// 纯函数：判定常规单轮 `DNS_QUERY_BYPASS_CACHE` 并发直查是否命中「单域/双域瞬态回退物理网卡」场景：
/// - 必须恰好为 3 个指定核心域；
/// - 至少已有 1 个核心域成功返回 `198.18.0.0/15` Fake-IP（证实 Mihomo Fake-IP 内核当前在线生效）；
/// - 绝不包含 `RealIpv6`（公网 IPv6 双栈真实泄漏一律 0 妥协立即判不通过）与 `Timeout`（防止弱网/离线额外叠加耗时）。
pub(crate) fn should_recheck_single_transient_jitter(probes: &[DomainProbe]) -> bool {
    has_all_three_core_domains(probes)
        && !all_passed(probes)
        && probes.iter().any(|p| p.outcome.is_pass())
        && !probes
            .iter()
            .any(|p| matches!(p.outcome, DnsOutcome::RealIpv6(_) | DnsOutcome::Timeout))
}

/// 记录常规单轮探测命中瞬态抖动但复核全绿的结构化 WARN 留痕（保留首轮公网 IPv4 泄漏线索与复核耗时，供排查 Split-DNS / 双网卡轮询间歇泄漏）
fn log_single_transient_jitter_recovered(
    first_probes: &[DomainProbe],
    rechecked: &[DomainProbe],
    recheck_ms: u64,
    total_ms: u64,
) {
    let real_ipv4_hosts: Vec<&'static str> = first_probes
        .iter()
        .filter(|p| matches!(p.outcome, DnsOutcome::RealIp(_)))
        .map(|p| p.host)
        .collect();
    let first_failed_hosts: Vec<&'static str> = first_probes
        .iter()
        .filter(|p| !p.outcome.is_pass())
        .map(|p| p.host)
        .collect();
    let event_name = if !real_ipv4_hosts.is_empty() {
        "dns_transient_real_ipv4_jitter"
    } else {
        "dns_transient_jitter_recovered"
    };
    let msg = format!(
        "DNS 首轮探测出现瞬态抖动但复核全绿（疑似 Split-DNS 或双网卡轮询间歇泄漏）: realIpv4Hosts=[{}] firstFailed=[{}] recheckMs={recheck_ms} totalMs={total_ms}",
        real_ipv4_hosts.join(", "),
        first_failed_hosts.join(", "),
    );
    let data = json!({
        "realIpv4Hosts": real_ipv4_hosts,
        "firstFailedHosts": first_failed_hosts,
        "recheckMs": recheck_ms,
        "totalMs": total_ms,
        "firstProbes": sanitized_probes_json(first_probes),
        "recheckedProbes": sanitized_probes_json(rechecked),
    });
    crate::logger::log_event("WARN", "preflight", event_name, Some(recheck_ms), msg, Some(data));
}

/// 可注入时钟与单轮查询的探测入口：仅当当前 `DNS_FIX_SCOPE` 持有待消费 `armed_attempt_id` 时进入 8s 复测循环；
/// 常规预检若命中部分域已落入 Fake-IP、个别域因 `BYPASS_CACHE` 并发竞态瞬时回退的抖动，短延迟 250ms 执行最多 1 次全三域复核并完整留痕。
pub(crate) async fn probe_core_domains_with<C, L, Fut>(clock: &C, mut lookup_round: L) -> Vec<DomainProbe>
where C: ProbeClock, L: FnMut(u64) -> Fut, Fut: Future<Output = Vec<DomainProbe>> {
    let armed = with_scope(|st| st.armed_attempt_id.take().map(|id| (id, st.entry))).flatten();
    if let Some((attempt_id, entry)) = armed {
        run_post_fix_recheck_loop(clock, lookup_round, attempt_id, entry).await
    } else {
        let r0 = clock.elapsed_ms();
        let probes = lookup_round(SINGLE_TIMEOUT_MS).await;
        if all_passed(&probes) {
            return probes;
        }
        log_round(1, "single", &probes, clock.elapsed_ms().saturating_sub(r0));
        if should_recheck_single_transient_jitter(&probes) {
            clock.sleep(Duration::from_millis(SINGLE_TRANSIENT_RECHECK_DELAY_MS)).await;
            let r1 = clock.elapsed_ms();
            let rechecked = lookup_round(SINGLE_TRANSIENT_RECHECK_TIMEOUT_MS).await;
            let recheck_ms = clock.elapsed_ms().saturating_sub(r1);
            log_round(2, "single_transient_recheck", &rechecked, recheck_ms);
            if all_passed(&rechecked) {
                let total_ms = clock.elapsed_ms().saturating_sub(r0);
                log_single_transient_jitter_recovered(&probes, &rechecked, recheck_ms, total_ms);
            }
            return rechecked;
        }
        probes
    }
}

/// 生产预检入口：委托给真实单调时钟与并发三域查询
pub(crate) async fn probe_core_domains() -> Vec<DomainProbe> {
    probe_core_domains_with(&RealProbeClock { started: Instant::now() }, probe_round).await
}

fn classify_nameserver_kind(raw: &str) -> &'static str {
    let main = raw.split('#').next().unwrap_or("").trim();
    if main.is_empty() {
        return "other";
    }
    let lower = main.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("h3://") || lower.starts_with("http://") {
        return "doh";
    }
    for (prefix, kind) in [("tls://", "dot"), ("quic://", "doq"), ("dhcp://", "dhcp"), ("system://", "system")] {
        if lower.starts_with(prefix) {
            return kind;
        }
    }
    if lower == "dhcp" || lower == "system" {
        return if lower == "dhcp" { "dhcp" } else { "system" };
    }
    let host_port = lower.strip_prefix("udp://").or_else(|| lower.strip_prefix("tcp://")).unwrap_or(&lower);
    let host_port = host_port.split(['/', '&']).next().unwrap_or("").trim();
    if host_port.parse::<Ipv4Addr>().is_ok() || host_port.parse::<SocketAddrV4>().is_ok() {
        return "ipv4";
    }
    let trimmed_v6 = host_port.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host_port);
    if trimmed_v6.parse::<Ipv6Addr>().is_ok() || host_port.parse::<SocketAddrV6>().is_ok() { "ipv6" } else { "other" }
}

/// 纯函数：从 YAML 提取强脱敏 dns 段摘要（仅统计 nameserver 条数与协议/地址类型，绝不截留原始 URL/路径/凭据/IP）
pub(crate) fn yaml_dns_brief(doc: &serde_yaml::Value) -> String {
    let dns = doc.get("dns");
    let bool_field = |k: &str| match dns.and_then(|d| d.get(k)) {
        None | Some(serde_yaml::Value::Null) => "unset",
        Some(serde_yaml::Value::Bool(true)) => "true",
        Some(serde_yaml::Value::Bool(false)) => "false",
        Some(_) => "invalid",
    };
    let enhanced_mode = match dns.and_then(|d| d.get("enhanced-mode")) {
        None | Some(serde_yaml::Value::Null) => "unset",
        Some(serde_yaml::Value::String(s)) if s.eq_ignore_ascii_case("fake-ip") => "fake-ip",
        Some(serde_yaml::Value::String(s)) if s.eq_ignore_ascii_case("redir-host") => "redir-host",
        Some(serde_yaml::Value::String(s)) if s.eq_ignore_ascii_case("normal") => "normal",
        Some(_) => "other",
    };
    const BUCKETS: [&str; 8] = ["doh", "dot", "doq", "dhcp", "system", "ipv4", "ipv6", "other"];
    let (mut counts, mut total) = ([0usize; 8], 0usize);
    if let Some(seq) = dns.and_then(|d| d.get("nameserver")).and_then(|v| v.as_sequence()) {
        for item in seq {
            total += 1;
            let kind = item.as_str().map(classify_nameserver_kind).unwrap_or("other");
            if let Some(idx) = BUCKETS.iter().position(|b| *b == kind) {
                counts[idx] += 1;
            }
        }
    }
    let types: Vec<String> = BUCKETS.iter().zip(counts.iter()).filter(|(_, &n)| n > 0).map(|(k, n)| format!("{k}×{n}")).collect();
    format!("yaml dns.enable={} enhanced-mode={} ipv6={} nameserver_count={total} types=[{}]", bool_field("enable"), enhanced_mode, bool_field("ipv6"), types.join(", "))
}

/// 修复前快照：TUN 是否在线、运行态 dns.enhanced-mode、YAML nameserver 摘要
pub(crate) async fn log_pre_fix_snapshot(ep: Option<&MihomoEndpoint>, doc: &serde_yaml::Value) {
    let brief = yaml_dns_brief(doc);
    let (online, tun, mode) = match ep {
        Some(ep) => match crate::mihomo::fetch_configs(ep).await {
            Ok(c) => (true, Some(c.tun_enable), c.dns_enhanced_mode),
            Err(e) => {
                crate::logger::log_swallow("preflight", "dns_fix_snapshot_fetch_configs", &e);
                (true, None, "fetch_failed".into())
            }
        },
        None => (false, None, "mihomo_offline".into()),
    };
    let msg = format!("DNS 修复前快照: mihomoOnline={online} tunOnline={tun:?} runtime.enhanced-mode={mode}; {brief}");
    let data = json!({ "mihomoOnline": online, "tunOnline": tun, "enhancedMode": mode, "yamlBrief": brief });
    crate::logger::log_event("INFO", "preflight", "dns_fix_snapshot", None, msg, Some(data));
}

/// 记录修复动作结果（YAML 写入 / 热重载 / 回滚等）：失败走 log_failure，成功走 INFO
pub(crate) fn log_fix_step(step: &str, res: Result<(), &str>, started: Instant) {
    let ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(()) => crate::logger::log_event("INFO", "preflight", "dns_fix_step", Some(ms), format!("DNS 修复步骤 {step} 成功"), Some(json!({ "step": step, "ok": true }))),
        Err(e) => crate::logger::log_failure("preflight", "dns_fix_step", "step_failed", Some(ms), format!("DNS 修复步骤 {step} 失败: {e}"), Some(json!({ "step": step }))),
    }
}

/// 刷新系统 DNS 缓存并记录结果（不再静默吞错）
pub(crate) async fn flush_dns_cache_logged() {
    #[cfg(windows)]
    {
        let t0 = Instant::now();
        let r = tokio::task::spawn_blocking(|| {
            use std::os::windows::process::CommandExt;
            crate::config::system_command("ipconfig").creation_flags(0x0800_0000).arg("/flushdns").status()
        })
        .await;
        match r {
            Ok(Ok(st)) if st.success() => log_fix_step("flushdns", Ok(()), t0),
            Ok(Ok(st)) => log_fix_step("flushdns", Err(&format!("exit={st}")), t0),
            Ok(Err(e)) => log_fix_step("flushdns", Err(&format!("io_error: {e}")), t0),
            Err(e) => log_fix_step("flushdns", Err(&format!("join_error: {e}")), t0),
        }
    }
}

#[cfg(test)]
#[path = "dns_probe_tests.rs"]
mod tests;
