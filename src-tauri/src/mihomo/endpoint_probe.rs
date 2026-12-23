//! Mihomo 控制端三态发现原语（TELEM-01 Fail-Closed）：
//! 严格保留命名管道枚举与 HTTP `/version` 候选探测的失败原因，
//! 区分 `Found`、`ConfirmedAbsent`（全部候选明确不存在/ConnectionRefused）与 `Indeterminate`（超时/HTTP 非 200/其他异常），
//! 杜绝将探测超时或未知错误折叠为 `None` 后误判为“确认离线”放行直连。

use super::pipe_client::{fetch_version_over_named_pipe_structured, PipeProbeError};
use super::{mihomo_http_client, MihomoEndpoint};
use crate::telemetry::direct_fallback::ControllerProbe;
use std::error::Error;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// B11：成功端点短时缓存有效期（3 秒），高频调用避免反复枚举管道与新建连接，传输失败时立即失效。
pub(crate) const DISCOVERED_ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(3);

type EndpointCacheSlot = Option<(MihomoEndpoint, Instant)>;

fn discovered_endpoint_cache() -> &'static Mutex<EndpointCacheSlot> {
    static CACHE: OnceLock<Mutex<EndpointCacheSlot>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// 纯函数：从端点缓存槽读取未过期的已发现端点。
pub(crate) fn read_cached_endpoint_from(
    slot: &Mutex<EndpointCacheSlot>,
    now: Instant,
    ttl: Duration,
) -> Option<MihomoEndpoint> {
    let guard = match slot.lock() {
        Ok(g) => g,
        Err(e) => {
            super::log_throttle::swallow("endpoint_cache_read_poisoned", "io_error", &e);
            return None;
        }
    };
    let (ep, ts) = guard.as_ref()?;
    (now.saturating_duration_since(*ts) < ttl).then(|| ep.clone())
}

/// 纯函数：写入最近一次成功发现的端点。
pub(crate) fn write_cached_endpoint_to(
    slot: &Mutex<EndpointCacheSlot>,
    ep: MihomoEndpoint,
    now: Instant,
) {
    match slot.lock() {
        Ok(mut guard) => *guard = Some((ep, now)),
        Err(e) => super::log_throttle::swallow("endpoint_cache_write_poisoned", "io_error", &e),
    }
}

/// 纯函数：立即失效端点缓存（请求失败或连接中断时调用）。
pub(crate) fn clear_cached_endpoint_in(slot: &Mutex<EndpointCacheSlot>) {
    match slot.lock() {
        Ok(mut guard) => *guard = None,
        Err(e) => super::log_throttle::swallow("endpoint_cache_clear_poisoned", "io_error", &e),
    }
}

/// 立即失效全局 Mihomo 端点短时缓存（`mihomo_request` 传输失败或探测异常时调用）。
pub(crate) fn invalidate_discovered_endpoint_cache() {
    clear_cached_endpoint_in(discovered_endpoint_cache());
}

/// 控制端发现三态结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointDiscoveryResult {
    /// 至少一个控制端候选响应正常（多候选部分成功时按优先级返回最高优先候选）
    Found(MihomoEndpoint),
    /// 管道枚举成功且无存活管道（或已消失），且全部 HTTP 候选均明确返回 `ConnectionRefused`
    ConfirmedAbsent,
    /// 至少一个候选发生超时、HTTP 非 200、管道枚举失败或其他未决错误，无法确认控制端离线
    Indeterminate(String),
}

impl EndpointDiscoveryResult {
    pub fn into_option(self) -> Option<MihomoEndpoint> {
        match self {
            Self::Found(ep) => Some(ep),
            Self::ConfirmedAbsent | Self::Indeterminate(_) => None,
        }
    }

    pub fn as_endpoint(&self) -> Option<&MihomoEndpoint> {
        match self {
            Self::Found(ep) => Some(ep),
            Self::ConfirmedAbsent | Self::Indeterminate(_) => None,
        }
    }

    pub(crate) fn to_controller_probe(&self) -> ControllerProbe {
        match self {
            Self::Found(_) => ControllerProbe::Present,
            Self::ConfirmedAbsent => ControllerProbe::ConfirmedAbsent,
            Self::Indeterminate(_) => ControllerProbe::Indeterminate,
        }
    }
}

/// 单个控制端候选（管道或 HTTP 地址）的探测结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CandidateProbeOutcome {
    Found(MihomoEndpoint),
    ConfirmedAbsent,
    Indeterminate(String),
}

/// 纯函数聚合器：按优先级合并多候选探测结果
/// - 任意候选 `Found`（即使其他候选超时或出错）→ 返回最高优先 `Found`；
/// - 否则若管道枚举失败、无任何候选被探测、或存在任意 `Indeterminate` → 返回 `Indeterminate`；
/// - 仅当管道枚举成功且全部候选明确 `ConfirmedAbsent` → 返回 `ConfirmedAbsent`。
pub(crate) fn aggregate_controller_discovery(
    pipe_enum_ok: bool,
    ordered_outcomes: Vec<CandidateProbeOutcome>,
) -> EndpointDiscoveryResult {
    for outcome in &ordered_outcomes {
        if let CandidateProbeOutcome::Found(ep) = outcome {
            return EndpointDiscoveryResult::Found(ep.clone());
        }
    }
    if !pipe_enum_ok {
        return EndpointDiscoveryResult::Indeterminate("pipe_enum_failed".into());
    }
    if ordered_outcomes.is_empty() {
        return EndpointDiscoveryResult::Indeterminate("no_candidates_probed".into());
    }
    for outcome in ordered_outcomes {
        if let CandidateProbeOutcome::Indeterminate(reason) = outcome {
            return EndpointDiscoveryResult::Indeterminate(reason);
        }
    }
    EndpointDiscoveryResult::ConfirmedAbsent
}

/// 检查 `reqwest::Error` 错误源链，仅在明确不是超时且底层 IO 错为 `ConnectionRefused` 时返回 `true`
fn is_reqwest_connection_refused(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return false;
    }
    let mut cur: Option<&(dyn Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::ConnectionRefused {
                return true;
            }
        }
        cur = e.source();
    }
    false
}

/// 探测单个 HTTP 控制端候选 `/version`，保留超时、ConnectionRefused、非 200 状态码与其他错误原因
pub(crate) async fn probe_http_controller_candidate(
    base_url: &str,
    secret: Option<&str>,
    timeout: Duration,
) -> CandidateProbeOutcome {
    let client = mihomo_http_client();
    let url = format!("{base_url}/version");
    let mut req = client.get(&url).timeout(timeout);
    if let Some(sec) = secret.filter(|s| !s.is_empty()) {
        req = req.header("Authorization", format!("Bearer {sec}"));
    }

    let resp = match tokio::time::timeout(timeout, req.send()).await {
        Err(_) => return CandidateProbeOutcome::Indeterminate("timeout".into()),
        Ok(Err(e)) => {
            if is_reqwest_connection_refused(&e) {
                return CandidateProbeOutcome::ConfirmedAbsent;
            }
            if e.is_timeout() {
                return CandidateProbeOutcome::Indeterminate("timeout".into());
            }
            let kind = if e.is_connect() {
                "connect_error"
            } else if e.is_builder() {
                "invalid_url"
            } else {
                "request_error"
            };
            return CandidateProbeOutcome::Indeterminate(kind.into());
        }
        Ok(Ok(resp)) => resp,
    };

    let status = resp.status().as_u16();
    if status != 200 {
        return CandidateProbeOutcome::Indeterminate(format!("http_status_{status}"));
    }

    let body = match tokio::time::timeout(timeout, resp.text()).await {
        Err(_) => return CandidateProbeOutcome::Indeterminate("body_timeout".into()),
        Ok(Err(_)) => return CandidateProbeOutcome::Indeterminate("body_read_error".into()),
        Ok(Ok(text)) => text,
    };

    match serde_json::from_str::<serde_json::Value>(&body) {
        Ok(val) if val.is_object() => {
            CandidateProbeOutcome::Found(MihomoEndpoint::Http(base_url.to_string()))
        }
        _ => CandidateProbeOutcome::Indeterminate("invalid_version_json".into()),
    }
}

/// 并发探测多个 HTTP 控制端候选，保留全部候选结果并保持配置优先级（idx 越小优先级越高）
pub(crate) async fn discover_http_candidates_with_timeout(
    http_candidates: Vec<String>,
    secret: Option<String>,
    timeout: Duration,
) -> Vec<CandidateProbeOutcome> {
    if http_candidates.is_empty() {
        return Vec::new();
    }
    let total = http_candidates.len();
    let mut set = tokio::task::JoinSet::new();
    for (idx, url) in http_candidates.into_iter().enumerate() {
        let sec = secret.clone();
        set.spawn(async move {
            let outcome = probe_http_controller_candidate(&url, sec.as_deref(), timeout).await;
            (idx, outcome)
        });
    }

    let mut ordered: Vec<Option<CandidateProbeOutcome>> = vec![None; total];
    while let Some(res) = set.join_next().await {
        match res {
            Ok((idx, outcome)) => {
                if idx == 0 && matches!(outcome, CandidateProbeOutcome::Found(_)) {
                    set.abort_all();
                    return vec![outcome];
                }
                if idx < total {
                    ordered[idx] = Some(outcome);
                }
            }
            Err(_) => {
                // JoinError 不得折叠为 ConfirmedAbsent，统一标记为未决
                if let Some(slot) = ordered.iter_mut().find(|s| s.is_none()) {
                    *slot = Some(CandidateProbeOutcome::Indeterminate("join_error".into()));
                }
            }
        }
    }

    ordered
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| CandidateProbeOutcome::Indeterminate("missing_outcome".into())))
        .collect()
}

/// 将打开命名管道时的底层 `std::io::Error` 分类为候选探测结果：
/// 仅当 `ErrorKind::NotFound` 且 `raw_os_error() == Some(2)` 时返回 `ConfirmedAbsent`，其余一律 `Indeterminate`。
pub(crate) fn classify_pipe_open_error(err: &std::io::Error) -> CandidateProbeOutcome {
    if err.kind() == std::io::ErrorKind::NotFound && err.raw_os_error() == Some(2) {
        CandidateProbeOutcome::ConfirmedAbsent
    } else {
        match err.raw_os_error() {
            Some(code) => CandidateProbeOutcome::Indeterminate(format!("pipe_open_os_error_{code}")),
            None => CandidateProbeOutcome::Indeterminate(format!("pipe_open_error_{:?}", err.kind())),
        }
    }
}

/// 将命名管道结构化 `/version` 探测结果映射为候选探测结果：
/// 仅 `PipeProbeError::ConfirmedNotFound` 归为 `ConfirmedAbsent`，其余错误一律 `Indeterminate`。
pub(crate) fn pipe_probe_result_to_outcome(
    pipe: String,
    res: Result<serde_json::Value, PipeProbeError>,
) -> CandidateProbeOutcome {
    match res {
        Ok(_) => CandidateProbeOutcome::Found(MihomoEndpoint::NamedPipe(pipe)),
        Err(PipeProbeError::ConfirmedNotFound) => CandidateProbeOutcome::ConfirmedAbsent,
        Err(PipeProbeError::Indeterminate(reason)) => CandidateProbeOutcome::Indeterminate(reason),
    }
}

/// 从目录项名称结果流中筛选 Mihomo 命名管道路径：
/// 严禁使用 `.flatten()` 吞掉单项错误，任一目录项报错立即记录结构化失败日志并返回 `Err`。
pub(crate) fn collect_mihomo_pipes_from_results<I>(iter: I) -> Result<Vec<String>, String>
where
    I: IntoIterator<Item = Result<String, std::io::Error>>,
{
    let mut pipes = Vec::new();
    for item in iter {
        match item {
            Ok(name) => {
                let lower = name.to_ascii_lowercase();
                if lower.contains("verge-mihomo") || lower.contains("mihomo") {
                    pipes.push(format!(r"\\.\pipe\{name}"));
                }
            }
            Err(e) => {
                let err_msg = format!("pipe_enum_entry_error:{e}");
                crate::logger::log_failure(
                    "mihomo",
                    "pipe_enum_entry_failed",
                    "io_error",
                    None,
                    format!("枚举命名管道目录项失败: {e}"),
                    Some(serde_json::json!({ "rawOsError": e.raw_os_error() })),
                );
                return Err(err_msg);
            }
        }
    }
    pipes.sort();
    Ok(pipes)
}

#[cfg(windows)]
fn enumerate_mihomo_pipes_checked() -> Result<Vec<String>, String> {
    let entries = match std::fs::read_dir(r"\\.\pipe\") {
        Ok(entries) => entries,
        Err(e) => {
            crate::logger::log_failure(
                "mihomo",
                "pipe_enum_failed",
                "io_error",
                None,
                format!(r"打开命名管道目录 \\.\pipe\ 失败: {e}"),
                Some(serde_json::json!({ "rawOsError": e.raw_os_error() })),
            );
            return Err(format!("read_dir_pipe:{e}"));
        }
    };
    collect_mihomo_pipes_from_results(
        entries.map(|res| res.map(|entry| entry.file_name().to_string_lossy().into_owned())),
    )
}

#[cfg(not(windows))]
fn enumerate_mihomo_pipes_checked() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// 真实控制端发现主流程：命中 3s 成功缓存直接返回；未命中时保留命名管道与 HTTP 候选失败原因，绝不将超时/未知错误折叠为 ConfirmedAbsent
pub(super) async fn discover_endpoint_detailed_inner() -> EndpointDiscoveryResult {
    if let Some(cached) = read_cached_endpoint_from(
        discovered_endpoint_cache(),
        Instant::now(),
        DISCOVERED_ENDPOINT_CACHE_TTL,
    ) {
        return EndpointDiscoveryResult::Found(cached);
    }

    let mut outcomes: Vec<CandidateProbeOutcome> = Vec::new();
    let pipe_enum_ok = match enumerate_mihomo_pipes_checked() {
        Ok(pipes) => {
            for pipe in pipes {
                match tokio::time::timeout(
                    Duration::from_millis(800),
                    fetch_version_over_named_pipe_structured(&pipe),
                )
                .await
                {
                    Err(_) => outcomes.push(CandidateProbeOutcome::Indeterminate("pipe_timeout".into())),
                    Ok(res) => match pipe_probe_result_to_outcome(pipe, res) {
                        CandidateProbeOutcome::Found(ep) => {
                            write_cached_endpoint_to(
                                discovered_endpoint_cache(),
                                ep.clone(),
                                Instant::now(),
                            );
                            return EndpointDiscoveryResult::Found(ep);
                        }
                        other => outcomes.push(other),
                    },
                }
            }
            true
        }
        Err(_) => false,
    };

    let mut http_candidates: Vec<String> = Vec::new();
    let (cfg_ctrl, secret) = super::clash_dir::read_clash_external_controller_and_secret_async().await;
    if let Some(ctrl) = cfg_ctrl {
        http_candidates.push(ctrl);
    }
    for fallback in ["http://127.0.0.1:9097", "http://127.0.0.1:9090"] {
        if !http_candidates.iter().any(|c| c == fallback) {
            http_candidates.push(fallback.to_string());
        }
    }

    let http_outcomes =
        discover_http_candidates_with_timeout(http_candidates, secret, Duration::from_millis(350)).await;
    outcomes.extend(http_outcomes);
    let result = aggregate_controller_discovery(pipe_enum_ok, outcomes);
    match &result {
        EndpointDiscoveryResult::Found(ep) => {
            write_cached_endpoint_to(discovered_endpoint_cache(), ep.clone(), Instant::now());
        }
        EndpointDiscoveryResult::ConfirmedAbsent | EndpointDiscoveryResult::Indeterminate(_) => {
            invalidate_discovered_endpoint_cache();
        }
    }
    result
}
