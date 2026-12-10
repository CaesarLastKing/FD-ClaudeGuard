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
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("无法解析 HTTP 状态行: {}", status_line.trim()))?;

    let mut header_bytes = n;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut server_wants_close = false;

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
            } else if k.eq_ignore_ascii_case("connection")
                && v_trim.to_ascii_lowercase().contains("close")
            {
                server_wants_close = true;
            }
        }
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
            for _ in 0..32 {
                let mut trailer = String::new();
                let tn = reader
                    .read_line(&mut trailer)
                    .await
                    .map_err(|e| format!("读取 chunk 结束尾行失败: {e}"))?;
                if tn == 0 || trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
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
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|e| format!("读取 chunk 尾换行失败: {e}"))?;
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

    // 既无 chunked 也无 Content-Length：回退 read_to_end 且标记连接不可复用
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .await
        .map_err(|e| format!("读取命名管道响应失败: {e}"))?;
    Ok((String::from_utf8_lossy(&out).to_string(), false))
}

/// 在任意异步双工流上执行单次 HTTP/1.1 `Connection: keep-alive` 请求并返回 `(status, body, can_keep_alive)`。
/// 严格按 `Transfer-Encoding: chunked` / `Content-Length` / 无体状态码精确边界读取，确保后续请求可在同一条连接上无缝复用。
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
    write_http_keepalive_request(reader, method, path, body).await?;
    let head = read_http_response_head(reader).await?;
    let (resp_body, can_keep_alive) = read_http_response_body(reader, method, &head).await?;
    Ok((head.status, resp_body, can_keep_alive))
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
async fn open_named_pipe_client_async(
    pipe_path: &str,
    method: &str,
    path: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let mut last_err = String::new();
    for attempt in 0..8u64 {
        match ClientOptions::new().open(pipe_path) {
            Ok(c) => return Ok(c),
            Err(e) => {
                last_err = format!("打开命名管道 {pipe_path} 失败: {e}");
                // Windows ERROR_PIPE_BUSY (231) 时异步退避重试，绝不阻塞工作线程
                if e.raw_os_error() == Some(231) || attempt < 3 {
                    tokio::time::sleep(Duration::from_millis(25 * (attempt + 1))).await;
                    continue;
                }
                break;
            }
        }
    }
    crate::logger::log_warn(
        "mihomo",
        format!("命名管道连接失败 ({method} {path}): {last_err}"),
    );
    Err(last_err)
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
        if let Ok((status, text, can_keep_alive)) =
            http_over_stream_keepalive(&mut pooled_reader, method, path, body).await
        {
            NAMED_PIPE_REUSES.fetch_add(1, Ordering::Relaxed);
            if can_keep_alive {
                return_pooled_named_pipe(pipe_path, pooled_reader);
            }
            return Ok((status, text));
        }
    }

    let client = open_named_pipe_client_async(pipe_path, method, path).await?;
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

    let val: Value = serde_json::from_str(body).map_err(|e| format!("解析 /configs 失败: {e}"))?;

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
        .unwrap_or("normal")
        .to_string();
    let dns_ipv6 = val
        .get("dns")
        .and_then(|d| d.get("ipv6"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let find_process_mode = val
        .get("find-process-mode")
        .and_then(|v| v.as_str())
        .unwrap_or("strict")
        .to_string();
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
    let val: Value = serde_json::from_str(body).map_err(|e| format!("解析 /proxies 失败: {e}"))?;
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
}
