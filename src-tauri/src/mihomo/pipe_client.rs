use super::MihomoConfigs;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::{Duration, Instant};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADER_LINES: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;

struct HttpResponseHead {
    status: u16,
    is_chunked: bool,
    content_length: Option<usize>,
    server_wants_close: bool,
}

/// 区分 Keep-Alive 复用连接上的失败阶段：仅写前/写阶段失败或幂等方法读状态行前 EOF 允许静默建连重试，
/// 防止非幂等请求（POST/PATCH）在已送达服务端后被重复重放。
enum KeepAliveStreamErr {
    Retryable(String),
    Fatal(String),
}

impl KeepAliveStreamErr {
    fn into_message(self) -> String {
        match self {
            Self::Retryable(m) | Self::Fatal(m) => m,
        }
    }
}

/// 按 RFC 9110 幂等方法：GET/HEAD/PUT/DELETE（切节点 PUT、热熔断 DELETE 重放无副作用）；POST/PATCH 不重试
fn is_idempotent_http_method(method: &str) -> bool {
    ["GET", "HEAD", "PUT", "DELETE"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
}

/// 复用连接读头失败时是否可安全重放：幂等方法，且排除 `PUT /configs`（强制重载配置，重放会让 TUN 与连接二次抖动）
fn is_safe_to_replay(method: &str, path: &str) -> bool {
    is_idempotent_http_method(method)
        && !(method.eq_ignore_ascii_case("PUT") && path.starts_with("/configs"))
}

/// 向异步流写入 HTTP/1.1 Keep-Alive 请求并 flush
async fn write_http_keepalive_request<S>(
    reader: &mut tokio::io::BufReader<S>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let payload = body.unwrap_or("");
    let request = if payload.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
            payload.len()
        )
    };

    reader
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("写入命名管道请求失败: {e}"))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|e| format!("刷新命名管道失败: {e}"))?;
    Ok(())
}

/// 解析 HTTP/1.1 响应状态行与全部响应头
async fn read_http_response_head<S>(
    reader: &mut tokio::io::BufReader<S>,
) -> Result<HttpResponseHead, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;

    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| format!("读取命名管道响应状态行失败: {e}"))?;
    if n == 0 {
        return Err("命名管道连接已关闭 (EOF)".to_string());
    }
    let mut parts = status_line.split_whitespace();
    let http_version = parts.next().unwrap_or("");
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("无法解析 HTTP 状态行: {}", status_line.trim()))?;

    let mut header_bytes = n;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let is_http_10 = http_version.eq_ignore_ascii_case("HTTP/1.0");
    let mut saw_keep_alive = false;
    let mut server_wants_close = false;
    let mut found_end_of_headers = false;

    for _ in 0..MAX_HTTP_HEADER_LINES {
        let mut line = String::new();
        let read_n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("读取命名管道响应头失败: {e}"))?;
        if read_n == 0 {
            return Err("读取命名管道响应头时遇到 EOF".to_string());
        }
        header_bytes = header_bytes.saturating_add(read_n);
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err("命名管道 HTTP 响应头超过上限".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            found_end_of_headers = true;
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let v_trim = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = v_trim.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if k.eq_ignore_ascii_case("connection") {
                let lower = v_trim.to_ascii_lowercase();
                if lower.contains("close") {
                    server_wants_close = true;
                }
                if lower.contains("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }

    if !found_end_of_headers {
        return Err("命名管道 HTTP 响应头行数超过上限（未见头结束空行）".to_string());
    }
    if is_http_10 && !saw_keep_alive {
        server_wants_close = true;
    }

    Ok(HttpResponseHead {
        status,
        is_chunked,
        content_length,
        server_wants_close,
    })
}

/// 严格按 RFC 边界读取 `Transfer-Encoding: chunked` 响应体并消费 trailer 空行
async fn read_chunked_http_body<S>(reader: &mut tokio::io::BufReader<S>) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let read_n = reader
            .read_line(&mut size_line)
            .await
            .map_err(|e| format!("读取 chunk 长度失败: {e}"))?;
        if read_n == 0 {
            return Err("读取 chunk 长度时遇到 EOF".to_string());
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("无效的 chunk 长度: {hex_part}"))?;
        if chunk_size == 0 {
            let mut found_trailer_end = false;
            for _ in 0..32 {
                let mut trailer = String::new();
                let tn = reader
                    .read_line(&mut trailer)
                    .await
                    .map_err(|e| format!("读取 chunk 结束尾行失败: {e}"))?;
                if tn == 0 {
                    return Err("读取 chunk trailer 时遇到意外 EOF".to_string());
                }
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    found_trailer_end = true;
                    break;
                }
            }
            if !found_trailer_end {
                return Err("命名管道 chunked trailer 行数超过上限（未见结束空行）".to_string());
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err("命名管道 chunked 响应体超过上限".to_string());
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .map_err(|e| format!("读取 chunk 数据失败: {e}"))?;
        let mut first = [0u8; 1];
        reader
            .read_exact(&mut first)
            .await
            .map_err(|e| format!("读取 chunk 尾换行失败: {e}"))?;
        match first[0] {
            b'\r' => {
                let mut lf = [0u8; 1];
                reader
                    .read_exact(&mut lf)
                    .await
                    .map_err(|e| format!("读取 chunk 尾 LF 失败: {e}"))?;
                if lf[0] != b'\n' {
                    return Err("无效的 chunk 尾换行（CR 后缺失 LF）".to_string());
                }
            }
            b'\n' => {}
            other => {
                return Err(format!("无效的 chunk 尾分隔字节: 0x{other:02x}"));
            }
        }
    }
    Ok(out)
}

/// 按响应头边界读取响应体并返回 `(body, can_keep_alive)`
async fn read_http_response_body<S>(
    reader: &mut tokio::io::BufReader<S>,
    method: &str,
    head: &HttpResponseHead,
) -> Result<(String, bool), String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let no_body_status = head.status == 204
        || head.status == 304
        || (100..200).contains(&head.status)
        || method.eq_ignore_ascii_case("HEAD");
    if no_body_status {
        return Ok((String::new(), !head.server_wants_close));
    }

    if head.is_chunked {
        let out = read_chunked_http_body(reader).await?;
        return Ok((
            String::from_utf8_lossy(&out).to_string(),
            !head.server_wants_close,
        ));
    }

    if let Some(len) = head.content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err("命名管道 Content-Length 超过上限".to_string());
        }
        let mut out = vec![0u8; len];
        if len > 0 {
            reader
                .read_exact(&mut out)
                .await
                .map_err(|e| format!("读取命名管道响应体失败: {e}"))?;
        }
        return Ok((
            String::from_utf8_lossy(&out).to_string(),
            !head.server_wants_close,
        ));
    }

    // 既无 chunked 也无 Content-Length：受控上限读取并标记连接不可复用
    let mut out = Vec::new();
    reader
        .take((MAX_HTTP_BODY_BYTES as u64) + 1)
        .read_to_end(&mut out)
        .await
        .map_err(|e| format!("读取命名管道响应失败: {e}"))?;
    if out.len() > MAX_HTTP_BODY_BYTES {
        return Err("命名管道无长度头响应体超过 32MB 上限".to_string());
    }
    Ok((String::from_utf8_lossy(&out).to_string(), false))
}

/// 在任意异步双工流上执行单次 HTTP/1.1 `Connection: keep-alive` 请求并返回 `(status, body, can_keep_alive)`。
/// 严格按 `Transfer-Encoding: chunked` / `Content-Length` / 无体状态码精确边界读取，自动跳过 1xx 临时响应并校验缓冲洁净。
#[cfg(any(windows, test))]
async fn http_over_stream_keepalive_classified<S>(
    reader: &mut tokio::io::BufReader<S>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String, bool), KeepAliveStreamErr>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    write_http_keepalive_request(reader, method, path, body)
        .await
        .map_err(KeepAliveStreamErr::Retryable)?;

    let mut head = read_http_response_head(reader).await.map_err(|e| {
        if is_safe_to_replay(method, path) {
            KeepAliveStreamErr::Retryable(e)
        } else {
            KeepAliveStreamErr::Fatal(e)
        }
    })?;

    // 跳过 1xx 中间信息响应（如 100 Continue，排除 101 Switching Protocols），严禁将其当作最终响应把后续 200 留进连接池
    let mut skipped_1xx = 0u8;
    while (100..200).contains(&head.status) && head.status != 101 {
        skipped_1xx += 1;
        if skipped_1xx > 4 {
            return Err(KeepAliveStreamErr::Fatal(
                "命名管道连续返回过多 1xx 信息响应".to_string(),
            ));
        }
        head = read_http_response_head(reader)
            .await
            .map_err(KeepAliveStreamErr::Fatal)?;
    }

    let (resp_body, can_keep_alive) = read_http_response_body(reader, method, &head)
        .await
        .map_err(KeepAliveStreamErr::Fatal)?;
    // 101 协议升级或 BufReader 残留未消费字节时一律禁止归还连接池，杜绝 HTTP Response Desync
    let clean_keep_alive =
        can_keep_alive && head.status != 101 && reader.buffer().is_empty();
    Ok((head.status, resp_body, clean_keep_alive))
}

#[cfg(any(windows, test))]
pub(super) async fn http_over_stream_keepalive<S>(
    reader: &mut tokio::io::BufReader<S>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String, bool), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    http_over_stream_keepalive_classified(reader, method, path, body)
        .await
        .map_err(KeepAliveStreamErr::into_message)
}

/// 命名管道 `/version` 探测结构化错误：仅打开期 `NotFound`+`raw_os_error==Some(2)` 为 `ConfirmedNotFound`，其余一律 `Indeterminate`
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PipeProbeError {
    ConfirmedNotFound,
    Indeterminate(String),
}

/// 将打开命名管道时的 `std::io::Error` 按单一真源分类为结构化探测错误
pub(crate) fn classify_pipe_open_io_error(err: &std::io::Error, pipe_path: &str) -> PipeProbeError {
    match super::endpoint_probe::classify_pipe_open_error(err) {
        super::endpoint_probe::CandidateProbeOutcome::ConfirmedAbsent => {
            PipeProbeError::ConfirmedNotFound
        }
        _ => PipeProbeError::Indeterminate(format!("打开命名管道 {pipe_path} 失败: {err}")),
    }
}

/// 在已打开的流上执行 `GET /version` 并校验 200 JSON 对象；打开后的任何读写/HTTP/JSON 错误一律 `Indeterminate`
#[cfg(any(windows, test))]
pub(crate) async fn fetch_version_over_stream_structured<S>(
    reader: &mut tokio::io::BufReader<S>,
) -> Result<(Value, bool), PipeProbeError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (status, body, ka) = http_over_stream_keepalive(reader, "GET", "/version", None)
        .await
        .map_err(PipeProbeError::Indeterminate)?;
    if status != 200 {
        return Err(PipeProbeError::Indeterminate(format!("http_status_{status}")));
    }
    match serde_json::from_str::<Value>(&body) {
        Ok(val) if val.is_object() => Ok((val, ka)),
        _ => Err(PipeProbeError::Indeterminate("invalid_version_json".into())),
    }
}

#[cfg(windows)]
const NAMED_PIPE_POOL_MAX_IDLE: usize = 4;
#[cfg(windows)]
const NAMED_PIPE_IDLE_TTL: Duration = Duration::from_secs(60);

#[cfg(windows)]
struct PooledNamedPipe {
    pipe_path: String,
    last_used: Instant,
    reader: tokio::io::BufReader<tokio::net::windows::named_pipe::NamedPipeClient>,
}

#[cfg(windows)]
static NAMED_PIPE_POOL: OnceLock<Mutex<Vec<PooledNamedPipe>>> = OnceLock::new();
#[cfg(windows)]
static NAMED_PIPE_OPENS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static NAMED_PIPE_REUSES: AtomicU64 = AtomicU64::new(0);

#[cfg(all(windows, test))]
pub fn named_pipe_pool_stats() -> (u64, u64) {
    (
        NAMED_PIPE_OPENS.load(Ordering::Relaxed),
        NAMED_PIPE_REUSES.load(Ordering::Relaxed),
    )
}

#[cfg(windows)]
fn take_pooled_named_pipe(
    pipe_path: &str,
) -> Option<tokio::io::BufReader<tokio::net::windows::named_pipe::NamedPipeClient>> {
    let lock = NAMED_PIPE_POOL.get_or_init(|| Mutex::new(Vec::new()));
    let mut pool = lock.lock().ok()?;
    // 清理过期连接与旧管道路径（如 Mihomo 重启切换管道名）
    pool.retain(|entry| {
        entry.pipe_path == pipe_path && entry.last_used.elapsed() < NAMED_PIPE_IDLE_TTL
    });
    pool.pop().map(|entry| entry.reader)
}

#[cfg(windows)]
fn return_pooled_named_pipe(
    pipe_path: &str,
    reader: tokio::io::BufReader<tokio::net::windows::named_pipe::NamedPipeClient>,
) {
    if !reader.buffer().is_empty() {
        return;
    }
    let lock = NAMED_PIPE_POOL.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut pool) = lock.lock() {
        pool.retain(|entry| {
            entry.pipe_path == pipe_path && entry.last_used.elapsed() < NAMED_PIPE_IDLE_TTL
        });
        if pool.len() < NAMED_PIPE_POOL_MAX_IDLE {
            pool.push(PooledNamedPipe {
                pipe_path: pipe_path.to_string(),
                last_used: Instant::now(),
                reader,
            });
        }
    }
}

#[cfg(windows)]
async fn open_named_pipe_client_structured(
    pipe_path: &str,
    method: &str,
    path: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, (PipeProbeError, String)> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let mut last_io_err: Option<std::io::Error> = None;
    for attempt in 0..8u64 {
        match ClientOptions::new().open(pipe_path) {
            Ok(c) => return Ok(c),
            Err(e) => {
                // Windows ERROR_PIPE_BUSY (231) 时异步退避重试，绝不阻塞工作线程
                let should_retry = e.raw_os_error() == Some(231) || attempt < 3;
                last_io_err = Some(e);
                if should_retry {
                    tokio::time::sleep(Duration::from_millis(25 * (attempt + 1))).await;
                    continue;
                }
                break;
            }
        }
    }
    let (probe_err, last_err) = match last_io_err {
        Some(e) => (classify_pipe_open_io_error(&e, pipe_path), format!("打开命名管道 {pipe_path} 失败: {e}")),
        None => (PipeProbeError::Indeterminate(format!("打开命名管道 {pipe_path} 失败: unknown")), format!("打开命名管道 {pipe_path} 失败: unknown")),
    };
    // 管道不可用时哨兵/轮询会高频重试：节流为同原因 60s 一条，并带 io_error 原因码
    super::log_throttle::failure(
        "pipe_open_failed",
        "io_error",
        "",
        None,
        format!("命名管道连接失败 ({method} {path}): {last_err}"),
    );
    Err((probe_err, last_err))
}

/// 通过命名管道执行结构化 `GET /version` 探测：优先复用连接池中空闲管道，复用失败回退新建管道以完整保留打开期精确 OS 错误码边界
#[cfg(windows)]
pub(super) async fn fetch_version_over_named_pipe_structured(pipe_path: &str) -> Result<Value, PipeProbeError> {
    if let Some(mut pooled) = take_pooled_named_pipe(pipe_path) {
        if let Ok((val, ka)) = fetch_version_over_stream_structured(&mut pooled).await {
            NAMED_PIPE_REUSES.fetch_add(1, Ordering::Relaxed);
            if ka { return_pooled_named_pipe(pipe_path, pooled); }
            return Ok(val);
        }
    }
    let client = open_named_pipe_client_structured(pipe_path, "GET", "/version").await.map_err(|(pe, _)| pe)?;
    NAMED_PIPE_OPENS.fetch_add(1, Ordering::Relaxed);
    let mut reader = tokio::io::BufReader::with_capacity(8192, client);
    let (val, ka) = fetch_version_over_stream_structured(&mut reader).await?;
    if ka { return_pooled_named_pipe(pipe_path, reader); }
    Ok(val)
}

#[cfg(not(windows))]
pub(super) async fn fetch_version_over_named_pipe_structured(_pipe_path: &str) -> Result<Value, PipeProbeError> {
    Err(PipeProbeError::Indeterminate("named_pipe_unsupported".into()))
}

/// 通过 Windows 原生 IOCP 异步命名管道执行 HTTP/1.1 Keep-Alive 请求：
/// - 优先从连接池借出同一条长连接（借出期间不持池锁，与 /delay 等长探活零互锁，取消安全）；
/// - 复用连接遇服务端断连/EOF 自动静默丢弃并新建管道重试一次，确保 300ms 哨兵检出延迟不劣化。
#[cfg(windows)]
pub(super) async fn http_over_named_pipe_async(
    pipe_path: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    if let Some(mut pooled_reader) = take_pooled_named_pipe(pipe_path) {
        match http_over_stream_keepalive_classified(&mut pooled_reader, method, path, body).await {
            Ok((status, text, can_keep_alive)) => {
                NAMED_PIPE_REUSES.fetch_add(1, Ordering::Relaxed);
                if can_keep_alive {
                    return_pooled_named_pipe(pipe_path, pooled_reader);
                }
                return Ok((status, text));
            }
            Err(KeepAliveStreamErr::Retryable(_)) => {
                // 仅在写阶段断连或幂等方法读头失败时丢弃旧管道并静默重建重试
            }
            Err(KeepAliveStreamErr::Fatal(err)) => {
                return Err(err);
            }
        }
    }

    let client = open_named_pipe_client_structured(pipe_path, method, path)
        .await
        .map_err(|(_, msg)| msg)?;
    NAMED_PIPE_OPENS.fetch_add(1, Ordering::Relaxed);
    let mut reader = tokio::io::BufReader::with_capacity(8192, client);
    let (status, text, can_keep_alive) =
        http_over_stream_keepalive(&mut reader, method, path, body).await?;
    if can_keep_alive {
        return_pooled_named_pipe(pipe_path, reader);
    }
    Ok((status, text))
}

/// 计算响应体内容的双 64-bit 强指纹（FNV-1a + 独立多项式哈希 + 字节长度），用于高频轮询报文未变时跳过 JSON 反序列化
fn body_content_fingerprint(body: &str) -> (u64, u64, usize) {
    let bytes = body.as_bytes();
    let mut fnv: u64 = 0xcbf29ce484222325;
    let mut poly: u64 = 0x9e3779b97f4a7c15;
    for &b in bytes {
        fnv ^= b as u64;
        fnv = fnv.wrapping_mul(0x100000001b3);
        poly = poly.wrapping_mul(65599).wrapping_add(b as u64).rotate_left(7);
    }
    (fnv, poly, bytes.len())
}

type BodyFingerprint = (u64, u64, usize);
type ConfigsParseCacheMap = HashMap<String, (BodyFingerprint, MihomoConfigs)>;
type ProxyGroupNowCacheMap = HashMap<String, (BodyFingerprint, Option<String>)>;
type ProxiesRawCacheMap = HashMap<String, (BodyFingerprint, HashMap<String, Value>)>;

static CONFIGS_PARSE_CACHE: OnceLock<Mutex<ConfigsParseCacheMap>> = OnceLock::new();
static PROXY_GROUP_NOW_CACHE: OnceLock<Mutex<ProxyGroupNowCacheMap>> = OnceLock::new();
static PROXIES_RAW_CACHE: OnceLock<Mutex<ProxiesRawCacheMap>> = OnceLock::new();

pub(super) fn parse_configs_body_cached(
    cache_key: &str,
    body: &str,
) -> Result<MihomoConfigs, String> {
    let fp = body_content_fingerprint(body);
    let lock = CONFIGS_PARSE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = lock.lock() {
        if let Some((cached_fp, cached_cfg)) = guard.get(cache_key) {
            if *cached_fp == fp {
                return Ok(cached_cfg.clone());
            }
        }
    }

    let val: Value = serde_json::from_str(body).map_err(|e| super::log_throttle::parse_err("configs_parse_failed", "/configs", e))?;

    let mixed_port = val
        .get("mixed-port")
        .and_then(|v| v.as_u64())
        .filter(|&p| p > 0 && p <= u16::MAX as u64)
        .or_else(|| {
            val.get("port")
                .and_then(|v| v.as_u64())
                .filter(|&p| p > 0 && p <= u16::MAX as u64)
        })
        .unwrap_or(7890) as u16;
    let ipv6 = val.get("ipv6").and_then(|v| v.as_bool()).unwrap_or(false);
    let tun_enable = val
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let dns_enhanced_mode = val
        .get("dns")
        .and_then(|d| d.get("enhanced-mode"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unreported")
        .to_string();
    let dns_ipv6 = val
        .get("dns")
        .and_then(|d| d.get("ipv6"))
        .and_then(|v| v.as_bool());
    let find_process_mode = val
        .get("find-process-mode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mode = val
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("rule")
        .to_string();

    let cfg = MihomoConfigs {
        mixed_port,
        ipv6,
        tun_enable,
        dns_enhanced_mode,
        mode,
        dns_ipv6,
        find_process_mode,
    };

    if let Ok(mut guard) = lock.lock() {
        if guard.len() >= 8 {
            guard.clear();
        }
        guard.insert(cache_key.to_string(), (fp, cfg.clone()));
    }
    Ok(cfg)
}

/// 诚实格式化 `dns.ipv6` 审计详情：未上报时明确标注「未上报（以实测 DNS 为准）」，严禁误标 "(OK)"
pub fn format_dns_ipv6_audit_label(dns_ipv6: Option<bool>) -> &'static str {
    match dns_ipv6 {
        Some(true) => "true (FAIL)",
        Some(false) => "false (OK)",
        None => "未上报（以实测 DNS 为准）",
    }
}

/// 诚实格式化 `find-process-mode` 审计详情：未上报时绝不默认成 strict 再标 "(OK)"
pub fn format_find_process_mode_audit_label(mode: Option<&str>) -> String {
    match mode.map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) if m.eq_ignore_ascii_case("off") => "off (FAIL)".to_string(),
        Some(m) => format!("{m} (OK)"),
        None => "未上报（以实测规则为准）".to_string(),
    }
}

/// 按响应体哈希缓存 `/proxies/{name}` 的 `now` 字段：响应字节完全未变时跳过 JSON 反序列化，内容任意变化立即重解
pub(super) fn parse_proxy_group_now_cached(cache_key: &str, body: &str) -> (Option<String>, bool) {
    let fp = body_content_fingerprint(body);
    let lock = PROXY_GROUP_NOW_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = lock.lock() {
        if let Some((cached_fp, cached_now)) = guard.get(cache_key) {
            if *cached_fp == fp {
                return (cached_now.clone(), true);
            }
        }
    }
    let parsed = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|val| val.get("now").and_then(|v| v.as_str()).map(|s| s.to_string()));
    if let Ok(mut guard) = lock.lock() {
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(cache_key.to_string(), (fp, parsed.clone()));
    }
    (parsed, false)
}

/// 按响应体哈希缓存全量 `/proxies` 反序列化结果，响应未变时直接复用
pub(super) fn parse_proxies_raw_cached(
    cache_key: &str,
    body: &str,
) -> Result<(HashMap<String, Value>, bool), String> {
    let fp = body_content_fingerprint(body);
    let lock = PROXIES_RAW_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = lock.lock() {
        if let Some((cached_fp, cached_map)) = guard.get(cache_key) {
            if *cached_fp == fp {
                return Ok((cached_map.clone(), true));
            }
        }
    }
    let val: Value = serde_json::from_str(body).map_err(|e| super::log_throttle::parse_err("proxies_parse_failed", "/proxies", e))?;
    let map = val
        .get("proxies")
        .and_then(|p| p.as_object())
        .ok_or_else(|| "Mihomo /proxies 响应缺少 proxies 字段".to_string())?;
    let parsed: HashMap<String, Value> = map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    if let Ok(mut guard) = lock.lock() {
        if guard.len() >= 2 {
            guard.clear();
        }
        guard.insert(cache_key.to_string(), (fp, parsed.clone()));
    }
    Ok((parsed, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keep_alive_stream_reuses_single_connection_across_content_length_chunked_and_204() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n1 = server.read(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.contains("GET /configs HTTP/1.1"));
            assert!(req1.contains("Connection: keep-alive"));
            let body1 = r#"{"mode":"rule","tun":{"enable":true}}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body1}",
                body1.len()
            );
            server.write_all(resp1.as_bytes()).await.unwrap();

            let n2 = server.read(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains("GET /proxies/Claude-Fixed HTTP/1.1"));
            let chunk = r#"{"now":"JP-01"}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
                chunk.len()
            );
            server.write_all(resp2.as_bytes()).await.unwrap();

            let n3 = server.read(&mut buf).await.unwrap();
            let req3 = String::from_utf8_lossy(&buf[..n3]);
            assert!(req3.contains("DELETE /connections/abc HTTP/1.1"));
            server
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let mut reader = tokio::io::BufReader::new(client);
        let (s1, b1, ka1) = http_over_stream_keepalive(&mut reader, "GET", "/configs", None)
            .await
            .unwrap();
        assert_eq!(s1, 200);
        assert!(b1.contains("\"mode\":\"rule\""));
        assert!(ka1);

        let (s2, b2, ka2) =
            http_over_stream_keepalive(&mut reader, "GET", "/proxies/Claude-Fixed", None)
                .await
                .unwrap();
        assert_eq!(s2, 200);
        assert_eq!(b2, r#"{"now":"JP-01"}"#);
        assert!(ka2);

        let (s3, b3, ka3) =
            http_over_stream_keepalive(&mut reader, "DELETE", "/connections/abc", None)
                .await
                .unwrap();
        assert_eq!(s3, 204);
        assert!(b3.is_empty());
        assert!(!ka3);

        server_task.await.unwrap();
    }

    #[test]
    fn proxy_group_now_and_proxies_hash_cache_skips_unchanged_and_updates_on_change() {
        let key = "test-ep-hash-cache|Claude-Fixed";
        let body_jp = r#"{"name":"Claude-Fixed","now":"JP-01","all":["JP-01","US-01"]}"#;
        let (v1, hit1) = parse_proxy_group_now_cached(key, body_jp);
        assert_eq!(v1.as_deref(), Some("JP-01"));
        assert!(!hit1);

        let (v2, hit2) = parse_proxy_group_now_cached(key, body_jp);
        assert_eq!(v2.as_deref(), Some("JP-01"));
        assert!(hit2);

        let body_hk = r#"{"name":"Claude-Fixed","now":"HK-01","all":["JP-01","HK-01"]}"#;
        let (v3, hit3) = parse_proxy_group_now_cached(key, body_hk);
        assert_eq!(v3.as_deref(), Some("HK-01"));
        assert!(!hit3);

        let raw_key = "test-ep-raw-cache";
        let raw1 = r#"{"proxies":{"Claude-Fixed":{"type":"Selector","now":"JP-01"}}}"#;
        let (m1, rhit1) = parse_proxies_raw_cached(raw_key, raw1).unwrap();
        assert!(!rhit1);
        assert_eq!(m1["Claude-Fixed"]["now"], "JP-01");
        let (m2, rhit2) = parse_proxies_raw_cached(raw_key, raw1).unwrap();
        assert!(rhit2);
        assert_eq!(m2["Claude-Fixed"]["now"], "JP-01");
    }

    #[tokio::test]
    async fn keep_alive_stream_rejects_oversized_headers_bad_chunk_crlf_and_skips_100_continue() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. 100 Continue 后紧跟 200 OK，必须跳过 100 读出真正 200 且不污染流
        let (client, mut server) = tokio::io::duplex(4096);
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server.read(&mut buf).await.unwrap();
            server
                .write_all(
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                )
                .await
                .unwrap();
        });
        let mut reader = tokio::io::BufReader::new(client);
        let (s, body, ka) = http_over_stream_keepalive(&mut reader, "GET", "/configs", None)
            .await
            .unwrap();
        assert_eq!(s, 200);
        assert_eq!(body, "ok");
        assert!(ka);
        t1.await.unwrap();

        // 2. 响应头超过 MAX_HTTP_HEADER_LINES 且无结束空行必须报错，严禁静默放行
        let (client2, mut server2) = tokio::io::duplex(8192);
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server2.read(&mut buf).await.unwrap();
            let mut resp = String::from("HTTP/1.1 200 OK\r\n");
            for i in 0..140 {
                resp.push_str(&format!("X-H-{i}: v\r\n"));
            }
            resp.push_str("\r\n");
            server2.write_all(resp.as_bytes()).await.unwrap();
        });
        let mut reader2 = tokio::io::BufReader::new(client2);
        assert!(http_over_stream_keepalive(&mut reader2, "GET", "/configs", None)
            .await
            .is_err());
        t2.await.unwrap();

        // 3. chunk 尾换行损坏（非 \r\n / \n）必须报错
        let (client3, mut server3) = tokio::io::duplex(4096);
        let t3 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server3.read(&mut buf).await.unwrap();
            server3
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n")
                .await
                .unwrap();
        });
        let mut reader3 = tokio::io::BufReader::new(client3);
        assert!(http_over_stream_keepalive(&mut reader3, "GET", "/configs", None)
            .await
            .is_err());
        t3.await.unwrap();

        // 4. 非幂等 POST 写完后读响应遇 EOF 返回 Fatal，不静默重放（PUT/DELETE 幂等，见 eof_on_reused_connection 用例）
        let (client4, mut server4) = tokio::io::duplex(4096);
        let t4 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server4.read(&mut buf).await.unwrap();
            drop(server4);
        });
        let mut reader4 = tokio::io::BufReader::new(client4);
        let res = http_over_stream_keepalive_classified(
            &mut reader4,
            "POST",
            "/configs?force=true",
            Some("{}"),
        )
        .await;
        assert!(matches!(res, Err(KeepAliveStreamErr::Fatal(_))));
        t4.await.unwrap();
    }

    #[test]
    fn parse_configs_body_cached_marks_missing_dns_as_unreported_instead_of_normal() {
        let mihomo_v119_body = r#"{"mixed-port":7890,"mode":"rule","ipv6":false,"tun":{"enable":true},"find-process-mode":"strict"}"#;
        let cfg = parse_configs_body_cached("test-missing-dns", mihomo_v119_body).unwrap();
        assert_eq!(cfg.dns_enhanced_mode, "unreported");
        assert_eq!(cfg.dns_ipv6, None);
        assert_eq!(cfg.find_process_mode.as_deref(), Some("strict"));
        assert!(cfg.tun_enable);
        assert_eq!(cfg.mode, "rule");

        let explicit_redir = r#"{"mixed-port":7890,"mode":"rule","tun":{"enable":true},"dns":{"enhanced-mode":"redir-host","ipv6":true}}"#;
        let cfg_redir = parse_configs_body_cached("test-explicit-redir", explicit_redir).unwrap();
        assert_eq!(cfg_redir.dns_enhanced_mode, "redir-host");
        assert_eq!(cfg_redir.dns_ipv6, Some(true));
        assert_eq!(cfg_redir.find_process_mode, None);

        let explicit_fake = r#"{"mixed-port":7890,"mode":"rule","tun":{"enable":true},"dns":{"enhanced-mode":"fake-ip","ipv6":false}}"#;
        let cfg_fake = parse_configs_body_cached("test-explicit-fake", explicit_fake).unwrap();
        assert_eq!(cfg_fake.dns_enhanced_mode, "fake-ip");
        assert_eq!(cfg_fake.dns_ipv6, Some(false));
        assert_eq!(cfg_fake.find_process_mode, None);

        // 缺失字段格式化后绝不含 "(OK)"
        let missing_dns_label = format_dns_ipv6_audit_label(None);
        assert!(!missing_dns_label.contains("(OK)"));
        assert!(missing_dns_label.contains("未上报（以实测 DNS 为准）"));

        let missing_fpm_label = format_find_process_mode_audit_label(None);
        assert!(!missing_fpm_label.contains("(OK)"));
        assert!(missing_fpm_label.contains("未上报"));
    }

    /// 复用连接被服务端回收后读响应头遇 EOF：幂等方法（含 PUT/DELETE）归 Retryable，POST/PATCH 归 Fatal
    #[tokio::test]
    async fn eof_on_reused_connection_retries_only_idempotent_methods() {
        for (method, retryable) in [
            ("GET", true),
            ("HEAD", true),
            ("PUT", true),
            ("DELETE", true),
            ("POST", false),
            ("PATCH", false),
        ] {
            use tokio::io::AsyncReadExt;
            let (client, mut server) = tokio::io::duplex(4096);
            // 对端收下请求后回收连接：写阶段成功，读响应头时遇 EOF
            let srv = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = server.read(&mut buf).await;
            });
            let mut reader = tokio::io::BufReader::new(client);
            let res = http_over_stream_keepalive_classified(&mut reader, method, "/x", None).await;
            srv.await.unwrap();
            match res {
                Err(KeepAliveStreamErr::Retryable(_)) => assert!(retryable, "{method}"),
                Err(KeepAliveStreamErr::Fatal(_)) => assert!(!retryable, "{method}"),
                Ok(_) => panic!("{method} 不应成功"),
            }
        }
    }

    #[test]
    fn config_reload_put_is_never_replayed() {
        assert!(!is_safe_to_replay("PUT", "/configs?force=true"));
        assert!(!is_safe_to_replay("put", "/configs"));
        assert!(is_safe_to_replay("PUT", "/proxies/Claude-Fixed"));
        assert!(is_safe_to_replay("DELETE", "/connections/abc"));
        assert!(!is_safe_to_replay("POST", "/proxies/x/delay"));
    }

    #[test]
    fn idempotent_method_set_is_exact() {
        for m in ["GET", "head", "PUT", "delete"] {
            assert!(is_idempotent_http_method(m), "{m}");
        }
        for m in ["POST", "PATCH"] {
            assert!(!is_idempotent_http_method(m), "{m}");
        }
    }
}
