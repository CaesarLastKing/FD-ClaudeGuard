use crate::config::AppConfig;
use crate::process::{kill_claude_process_tree, list_claude_processes};
use crate::protocol::{
    DIAG_MANIFEST_MAGIC, DIAG_MANIFEST_MAGIC_HEX, FD_ERR_BACKUP_TX, REDACT_PLACEHOLDER,
};
use crate::state::{GuardSnapshot, PreflightReport};
use crate::watchdog::LogEvent;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MAX_BACKUP_RETENTION: usize = 10;
/// 单个未知二进制文件保护阈值（50 MiB）：超过此体积且非明确日志/缓存时自动跳过保护，杜绝打包卡死或误删 VM 镜像
const PROTECTED_LARGE_FILE_BYTES: u64 = 50 * 1024 * 1024;
/// 超过 4 MiB 的备份条目改用 Stored 极速直写，避免纯 Rust 单线程 Deflate 卡顿
const ZIP_STORED_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

/// 清理分类 ID（前后端严格对齐）
pub const CLEAN_CAT_AUTH: &str = "auth";
pub const CLEAN_CAT_CLI_AUTH: &str = "cli_auth_and_backups";
pub const CLEAN_CAT_ACCOUNT_SESSIONS: &str = "account_sessions";
pub const CLEAN_CAT_LOGS: &str = "logs";
pub const CLEAN_CAT_TELEMETRY: &str = "telemetry";
pub const CLEAN_CAT_CACHE: &str = "cache";
pub const CLEAN_CAT_MCP_SESSIONS: &str = "mcp_sessions";

pub const DEFAULT_CLEAN_CATEGORIES: &[&str] = &[
    CLEAN_CAT_AUTH,
    CLEAN_CAT_CLI_AUTH,
    CLEAN_CAT_ACCOUNT_SESSIONS,
    CLEAN_CAT_LOGS,
    CLEAN_CAT_TELEMETRY,
    CLEAN_CAT_CACHE,
];

/// 清理前透明预览弹窗的单条分类明细
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupCategoryPreview {
    pub id: String,
    pub title: String,
    pub description: String,
    pub default_selected: bool,
    pub will_backup: bool,
    pub file_count: usize,
    pub total_bytes: u64,
    pub size_label: String,
    pub sample_paths: Vec<String>,
    /// 该分类下识别到的脱敏账号信息（供用户决定是全清还是取消勾选保留对应端登录态）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_summary: Option<String>,
}

/// 始终锁定保护不打包不删除项汇总
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedSummary {
    pub file_count: usize,
    pub total_bytes: u64,
    pub size_label: String,
    pub reasons: Vec<String>,
}

/// 清理前透明清单完整预览结果
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupPlanPreview {
    pub detected_install_modes: Vec<String>,
    pub active_claude_procs: u32,
    pub categories: Vec<CleanupCategoryPreview>,
    pub protected: ProtectedSummary,
    pub scanned_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    pub file_name: String,
    pub full_path: String,
    pub kind: String, // "clean" | "pre-restore" | "manual" | "legacy"
    pub created_at: String,
    pub created_ts: i64,
    pub size_bytes: u64,
    pub size_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticBundleResult {
    pub zip_path: String,
    pub prompt_markdown: String,
    pub manifest_magic: u32,
}

/// 严格正则脱敏引擎（100% 遵循 docs/standards/protocol-constants.md 统一占位符 `<REDACTED:2W>`）
/// 涵盖：邮箱、Bearer/OAuth/API/JWT Token、SessionKey/cf_clearance、完整公网 IPv4 & IPv6、Windows 用户名路径（含 JSON 双反斜杠）、订阅链接凭证
pub fn sanitize_sensitive_text(input: &str) -> String {
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_BEARER: OnceLock<Regex> = OnceLock::new();
    static RE_JWT: OnceLock<Regex> = OnceLock::new();
    static RE_SK_ANT: OnceLock<Regex> = OnceLock::new();
    static RE_SK_GENERIC: OnceLock<Regex> = OnceLock::new();
    static RE_KV_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_USER_PATH: OnceLock<Regex> = OnceLock::new();
    static RE_IPV6: OnceLock<Regex> = OnceLock::new();
    static RE_IPV4: OnceLock<Regex> = OnceLock::new();
    static RE_URL_TOKEN: OnceLock<Regex> = OnceLock::new();
    static RE_SUB_PATH: OnceLock<Regex> = OnceLock::new();
    static RE_URL_USERINFO: OnceLock<Regex> = OnceLock::new();
    static RE_COOKIE_HEADER: OnceLock<Regex> = OnceLock::new();
    static RE_THIRD_PARTY_SECRET: OnceLock<Regex> = OnceLock::new();

    static RE_URLENC_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_URL_TOKEN_ENCODED: OnceLock<Regex> = OnceLock::new();

    // 邮箱本地部分剔除 `%`，防止 `prev=a***b%26email%3Dvictim%40gmail.com` 跨参数吞噬 `***` 逃逸
    let re_email = RE_EMAIL.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9._+*-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap()
    });
    let re_urlenc_email = RE_URLENC_EMAIL.get_or_init(|| {
        Regex::new(r"(?i)[A-Za-z0-9._+*-]+%40[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap()
    });
    let re_bearer = RE_BEARER
        .get_or_init(|| Regex::new(r"(?i)(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}").unwrap());
    // TELEM-02：同时覆盖标准 3 段式、日志截断后的 2 段式 JWT，以及 `%3D`/`%22` URL 编码后无 `\b` 边界的 JWT
    let re_jwt = RE_JWT.get_or_init(|| {
        Regex::new(r"(^|[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2})(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]{4,})?)").unwrap()
    });
    let re_sk_ant =
        RE_SK_ANT.get_or_init(|| Regex::new(r"sk-ant-[A-Za-z0-9_-]{8,}").unwrap());
    let re_sk_generic = RE_SK_GENERIC.get_or_init(|| {
        Regex::new(r"(^|[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2})(sk-[A-Za-z0-9_-]{16,})").unwrap()
    });
    let re_third_party_secret = RE_THIRD_PARTY_SECRET.get_or_init(|| {
        Regex::new(r"\b(?:(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b|ya29\.[0-9A-Za-z._-]{20,}|1//[0-9A-Za-z_-]{20,})").unwrap()
    });
    // 整行多值 HTTP Cookie / Set-Cookie 头（排除转义反斜杠 \ 防破坏 JSON 语法，且要求含 = 键值避免误伤普通日志）
    let re_cookie_header = RE_COOKIE_HEADER.get_or_init(|| {
        Regex::new(r#"(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n"'}\\=;]+=[^\r\n"'}\\]+)"#).unwrap()
    });
    // P1-C5：保留 key 与 value 周围的原始引号/转义引号（不破坏 JSON 语法），且对带引号值完整匹配到闭合引号（覆盖含空格与多值 Cookie）
    let re_kv = RE_KV_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(sessionKey|oauth_token|oauthToken|access_token|accessToken|refresh_token|refreshToken|id_token|idToken|cookie|set-cookie|cf_clearance|__cf_bm|cf_chl_2|ant-did|lastActiveOrg|activitySessionId|_cfuvid|__Secure-next-auth\.session-token|ajs_user_id|x-api-key|anthropic-api-key|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|api_key|apiKey|authorization|client_secret|secret|password|passwd|pwd|sub_token|auth_token|private_key|privateKey)(\\?["']?\s*[:=]\s*)(?:(\\")([^"\\\r\n]*)(\\")|(")([^"\\\r\n]*)(")|(')([^'\\\r\n]*)(')|([^\s"',;}{\\]+))"#,
        )
        .unwrap()
    });
    // 脱敏代理/HTTP URL 内嵌账密或单 Token（严格排除 JSON 引号/逗号/括号等非 authority 字符，绝不跨字段吞噬脱敏邮箱）
    let re_url_userinfo = RE_URL_USERINFO.get_or_init(|| {
        Regex::new(r#"(?i)((?:https?|socks5h?)://)([^/\s@?"'#,;{}\[\]\\]+)(@)"#).unwrap()
    });
    // 同时覆盖普通路径、含空格/括号用户名、行尾/逗号/分号前多词用户名、引号尾无斜杠路径及 JSON 双反斜杠，线性零回溯
    let re_user_path = RE_USER_PATH.get_or_init(|| {
        Regex::new(
            r#"(?i)([A-Z]:[/\\]+Users[/\\]+)(?:[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；](?:[^/\\\x22'\x7d\r\n:=<>|?*,;，；]*[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；])?(?:[/\\]|["'\x7d\r\n])|[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；]+(?:[ \t]+[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；]+){1,3}(?:[,;\r\n]|$)|[^/\\\s\x22'\x7d\r\n:=<>|?*,;()\[\]，；]+)"#,
        )
        .unwrap()
    });
    static RE_UNIX_USER_PATH: OnceLock<Regex> = OnceLock::new();
    let re_unix_user_path = RE_UNIX_USER_PATH.get_or_init(|| {
        Regex::new(r#"(^|[^A-Za-z0-9._-])(/(?:mnt/[a-zA-Z]|[a-zA-Z])/[Uu]sers/|/Users/|/home/)(?:[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；](?:[^/\\\x22'\x7d\r\n:=<>|?*,;，；]*[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；])?(?:/|["'\x7d\r\n])|[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；]+(?:[ \t]+[^/\\\s\x22'\x7d\r\n:=<>|?*,;，；]+){1,3}(?:[,;\r\n]|$)|[^/\\\s\x22'\x7d\r\n:=<>|?*,;()\[\]，；]+)"#).unwrap()
    });
    // ACC-P0-6 + P1-C5 + TELEM-02：强制前导非字母数字边界 (^|[^0-9a-z])（不含 `_`），既完整保留 `node:`/`interface:` 单词前缀，又精准脱敏 `host_2408:...` 下划线紧邻公网 IPv6
    let re_ipv6 = RE_IPV6.get_or_init(|| {
        Regex::new(r"(?i)(^|[^0-9a-z])(\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f.:]{0,15}\]?)").unwrap()
    });
    let re_ipv4 = RE_IPV4.get_or_init(|| {
        Regex::new(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b").unwrap()
    });
    // T-303：脱敏机场订阅 URL 或查询参数中的 token / key / secret / auth / api_key / access_token / sub_token / sessionKey（排除反斜杠防破坏转义引号）
    let re_url_token = RE_URL_TOKEN.get_or_init(|| {
        Regex::new(r#"(?i)([?&](?:access_token|id_token|refresh_token|api_key|apikey|sub_token|sessionkey|token|key|secret|auth|password|pass|pwd)=)([^&\s\x22'\x7d\\#]+)"#).unwrap()
    });
    // TELEM-02：覆盖 URL 编码后的查询参数密钥（纯线性 DFA 正则不吞 `%26`/`%23`，单次扫描零回溯）
    let re_url_token_encoded = RE_URL_TOKEN_ENCODED.get_or_init(|| {
        Regex::new(r#"(?i)((?:[?&]|%3f|%26)(?:access_token|id_token|refresh_token|api_key|apikey|sub_token|sessionkey|token|key|secret|auth|password|pass|pwd)(?:=|%3d))(?:[^%&\s\x22'\x7d\\#]|%[^2\s\x22'\x7d\\#&]|%2[^36\s\x22'\x7d\\#&])+"#).unwrap()
    });
    // 路径型订阅链接（如 /subscribe/<token>、/link/<token>）
    let re_sub_path = RE_SUB_PATH.get_or_init(|| {
        Regex::new(r"(?i)(/(?:api/v1/client/)?(?:subscribe|sub|link)/)([A-Za-z0-9._~-]{8,})").unwrap()
    });

    // 必须先脱敏代理节点分享 URI，避免邮箱/IP 替换产生的 `<REDACTED:2W>` 里的 `>` 截断分享 URI 尾部端口/查询/备注
    let mut out = crate::logger::sanitize_ext::redact_proxy_uris(input);
    // 已脱敏邮箱（含 *** 如 demo***88@example.com）保留可读后缀，仅对未脱敏明文邮箱打码（含 %40 URL 编码邮箱）
    out = re_email
        .replace_all(&out, |caps: &Captures| {
            let matched = &caps[0];
            if matched.contains("***") {
                matched.to_string()
            } else {
                REDACT_PLACEHOLDER.to_string()
            }
        })
        .to_string();
    out = re_urlenc_email
        .replace_all(&out, |caps: &Captures| {
            let matched = &caps[0];
            if matched.contains("***") {
                matched.to_string()
            } else {
                REDACT_PLACEHOLDER.to_string()
            }
        })
        .to_string();
    out = re_bearer
        .replace_all(&out, |caps: &Captures| {
            format!("{} {REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    out = re_jwt
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    out = re_sk_ant.replace_all(&out, REDACT_PLACEHOLDER).to_string();
    out = re_sk_generic
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    out = re_third_party_secret
        .replace_all(&out, REDACT_PLACEHOLDER)
        .to_string();
    out = re_cookie_header
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    out = re_kv
        .replace_all(&out, |caps: &Captures| {
            let key = &caps[1];
            let sep_part = &caps[2];
            if let (Some(q1), Some(val), Some(q2)) = (caps.get(3), caps.get(4), caps.get(5)) {
                if key.eq_ignore_ascii_case("authorization")
                    && (val.as_str().to_ascii_lowercase().starts_with("bearer ")
                        || val.as_str().to_ascii_lowercase().starts_with("basic "))
                {
                    caps[0].to_string()
                } else {
                    format!("{key}{sep_part}{}{REDACT_PLACEHOLDER}{}", q1.as_str(), q2.as_str())
                }
            } else if let (Some(q1), Some(val), Some(q2)) = (caps.get(6), caps.get(7), caps.get(8)) {
                if key.eq_ignore_ascii_case("authorization")
                    && (val.as_str().to_ascii_lowercase().starts_with("bearer ")
                        || val.as_str().to_ascii_lowercase().starts_with("basic "))
                {
                    caps[0].to_string()
                } else {
                    format!("{key}{sep_part}{}{REDACT_PLACEHOLDER}{}", q1.as_str(), q2.as_str())
                }
            } else if let (Some(q1), Some(val), Some(q2)) = (caps.get(9), caps.get(10), caps.get(11)) {
                if key.eq_ignore_ascii_case("authorization")
                    && (val.as_str().to_ascii_lowercase().starts_with("bearer ")
                        || val.as_str().to_ascii_lowercase().starts_with("basic "))
                {
                    caps[0].to_string()
                } else {
                    format!("{key}{sep_part}{}{REDACT_PLACEHOLDER}{}", q1.as_str(), q2.as_str())
                }
            } else if let Some(val) = caps.get(12) {
                if key.eq_ignore_ascii_case("authorization")
                    && (val.as_str().eq_ignore_ascii_case("bearer")
                        || val.as_str().eq_ignore_ascii_case("basic"))
                {
                    caps[0].to_string()
                } else {
                    format!("{key}{sep_part}{REDACT_PLACEHOLDER}")
                }
            } else {
                caps[0].to_string()
            }
        })
        .to_string();
    out = re_user_path
        .replace_all(&out, |caps: &Captures| {
            let full = &caps[0];
            let prefix = &caps[1];
            let suffix = full
                .chars()
                .last()
                .filter(|&c| matches!(c, '/' | '\\' | '"' | '\'' | '}' | ',' | ';' | '\r' | '\n'));
            match suffix {
                Some(sep) => format!("{prefix}{REDACT_PLACEHOLDER}{sep}"),
                None => format!("{prefix}{REDACT_PLACEHOLDER}"),
            }
        })
        .to_string();
    out = re_unix_user_path
        .replace_all(&out, |caps: &Captures| {
            let suffix = caps[0]
                .chars()
                .last()
                .filter(|&c| matches!(c, '/' | '"' | '\'' | '}' | ',' | ';' | '\r' | '\n'));
            match suffix {
                Some(sep) => format!("{}{}{REDACT_PLACEHOLDER}{sep}", &caps[1], &caps[2]),
                None => format!("{}{}{REDACT_PLACEHOLDER}", &caps[1], &caps[2]),
            }
        })
        .to_string();
    out = re_ipv6
        .replace_all(&out, |caps: &Captures| {
            let boundary_prefix = &caps[1];
            let raw = &caps[2];
            // R2-P1-9 + P1-C5：配合前导非字母数字边界，安全剥离句尾标点 `.` 与 `:port`，同时保留 `::` 合法压缩开头
            let (leading_prefix, rest_after_lead) =
                if raw.starts_with(':') && !raw.starts_with("::") {
                    (":", &raw[1..])
                } else {
                    ("", raw)
                };
            let body_no_trail_dot = rest_after_lead.trim_end_matches('.');
            let trailing_dot = &rest_after_lead[body_no_trail_dot.len()..];
            let has_brackets = body_no_trail_dot.starts_with('[') && body_no_trail_dot.ends_with(']');
            let trimmed = body_no_trail_dot.trim_matches(|c| c == '[' || c == ']');
            if trimmed.len() == 8
                && trimmed.as_bytes().get(2) == Some(&b':')
                && trimmed.as_bytes().get(5) == Some(&b':')
            {
                return format!("{boundary_prefix}{raw}");
            }
            fn parse_v6_with_opt_port(
                candidate: &str,
                has_brackets: bool,
            ) -> Option<(std::net::Ipv6Addr, &str)> {
                if let Ok(addr) = candidate.parse::<std::net::Ipv6Addr>() {
                    Some((addr, ""))
                } else if !has_brackets {
                    candidate.rsplit_once(':').and_then(|(ip_part, port_part)| {
                        if !port_part.is_empty()
                            && port_part.len() <= 5
                            && port_part.bytes().all(|b| b.is_ascii_digit())
                        {
                            ip_part
                                .parse::<std::net::Ipv6Addr>()
                                .ok()
                                .map(|addr| (addr, &candidate[ip_part.len()..]))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                }
            }
            let parsed_triple: Option<(&str, std::net::Ipv6Addr, &str)> =
                if let Some((addr, port_suffix)) = parse_v6_with_opt_port(trimmed, has_brackets) {
                    Some(("", addr, port_suffix))
                } else if !has_brackets {
                    // 兼容 `node:2408:...` 中单词尾部 hex（如 `de:`）被并入 9 段匹配的情况
                    trimmed.split_once(':').and_then(|(word_tail, rest_ip)| {
                        parse_v6_with_opt_port(rest_ip, has_brackets)
                            .map(|(addr, port_suffix)| (word_tail, addr, port_suffix))
                    })
                } else {
                    None
                };
            if let Some((word_tail, addr, port_suffix)) = parsed_triple {
                let seg0 = addr.segments()[0];
                let word_colon = if word_tail.is_empty() {
                    String::new()
                } else {
                    format!("{word_tail}:")
                };
                if addr.is_loopback() || addr.is_unspecified() || (seg0 & 0xffc0) == 0xfe80 {
                    format!("{boundary_prefix}{raw}")
                } else if has_brackets {
                    format!("{boundary_prefix}{leading_prefix}{word_colon}[{REDACT_PLACEHOLDER}]{trailing_dot}")
                } else {
                    format!("{boundary_prefix}{leading_prefix}{word_colon}{REDACT_PLACEHOLDER}{port_suffix}{trailing_dot}")
                }
            } else {
                format!("{boundary_prefix}{raw}")
            }
        })
        .to_string();
    out = re_ipv4
        .replace_all(&out, |caps: &Captures| {
            let a = &caps[1];
            let b = &caps[2];
            let is_rfc1918_172 = a == "172"
                && b.parse::<u8>()
                    .map(|n| (16..=31).contains(&n))
                    .unwrap_or(false);
            // 保留本地回环、Fake-IP (198.18/19) 与 RFC1918 内网地址 (10/8, 172.16/12, 192.168/16) 便于排障，公网 IP 统一打码
            if a == "127"
                || (a == "198" && (b == "18" || b == "19"))
                || a == "10"
                || is_rfc1918_172
                || (a == "192" && b == "168")
            {
                caps[0].to_string()
            } else {
                REDACT_PLACEHOLDER.to_string()
            }
        })
        .to_string();

    out = re_url_userinfo
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}{}", &caps[1], &caps[3])
        })
        .to_string();
    out = re_url_token
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    out = re_url_token_encoded
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    out = re_sub_path
        .replace_all(&out, |caps: &Captures| {
            format!("{}{REDACT_PLACEHOLDER}", &caps[1])
        })
        .to_string();
    // 委托脱敏已缓存的自定义 CLAUDE_CONFIG_DIR 路径（代理节点分享 URI 已在首步完成脱敏）
    crate::logger::sanitize_ext::redact_custom_claude_dir(&out)
}

/// T-302/T-303 + ACC-P0-6：面向云端遥测与匿名排障上报的强脱敏函数（额外剥离完整 UUID、半脱敏邮箱与 32 位 hex 指纹）
pub fn sanitize_for_telemetry(input: &str) -> String {
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    static RE_MASKED_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_HEX32: OnceLock<Regex> = OnceLock::new();
    let re_uuid = RE_UUID.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap()
    });
    // R2-P1-9 + TELEM-02：同时覆盖 `@` 与 `%40` URL 编码半脱敏掩码邮箱
    let re_masked_email = RE_MASKED_EMAIL.get_or_init(|| {
        Regex::new(r"(?i)[A-Za-z0-9._+*-]*\*{2,}[A-Za-z0-9._+*-]*(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap()
    });
    let re_hex32 = RE_HEX32.get_or_init(|| Regex::new(r"(?i)\b[0-9a-f]{32}\b").unwrap());
    let base = sanitize_sensitive_text(input);
    let step1 = re_uuid.replace_all(&base, REDACT_PLACEHOLDER);
    let step2 = re_masked_email.replace_all(&step1, REDACT_PLACEHOLDER);
    re_hex32.replace_all(&step2, REDACT_PLACEHOLDER).to_string()
}

/// 递归强脱敏任意 JSON 值中的所有键名与字符串字段（所有出站遥测 Payload 统一经过此兜底）
pub fn sanitize_json_value_for_telemetry(v: serde_json::Value) -> serde_json::Value {
    crate::logger::sanitize_ext::sanitize_json_value_with(v, sanitize_for_telemetry)
}

pub fn backups_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("FDtools-Backups")
}

fn infer_backup_kind(file_name: &str) -> String {
    if file_name.contains("-pre-restore-contaminated-") {
        "pre-restore-contaminated".into()
    } else if file_name.contains("-pre-restore-") {
        "pre-restore".into()
    } else if file_name.contains("-clean-contaminated-") {
        "clean-contaminated".into()
    } else if file_name.contains("-manual-contaminated-") {
        "manual-contaminated".into()
    } else if file_name.contains("-clean-") {
        "clean".into()
    } else if file_name.contains("-manual-") {
        "manual".into()
    } else {
        "legacy".into()
    }
}

pub fn list_backups_in(dir: &Path) -> Vec<BackupInfo> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("zip") {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let file_name = entry.file_name().to_string_lossy().to_string();
        let size_bytes = meta.len();
        let (created_at, created_ts) = meta
            .modified()
            .ok()
            .map(|t| {
                let dt: chrono::DateTime<chrono::Local> = t.into();
                (dt.format("%Y-%m-%d %H:%M:%S").to_string(), dt.timestamp_millis())
            })
            .unwrap_or_else(|| ("-".into(), 0));
        list.push(BackupInfo {
            kind: infer_backup_kind(&file_name),
            file_name,
            full_path: path.to_string_lossy().to_string(),
            created_at,
            created_ts,
            size_bytes,
            size_label: format_size(size_bytes),
        });
    }
    // 严格按实际创建/修改时间戳降序排列（同毫秒按文件名兜底）
    list.sort_by(|a, b| b.created_ts.cmp(&a.created_ts).then_with(|| b.file_name.cmp(&a.file_name)));
    list
}

/// 全仓唯一备份压缩包文件名校验原语（阻断空串、非 `.zip`、`..`、`/`、`\`、Windows 盘符 `:` 与多路径组件）
pub(crate) fn validate_safe_backup_zip_name(file_name: &str) -> Result<(), String> {
    if file_name.is_empty()
        || !file_name.ends_with(".zip")
        || file_name.contains("..")
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains(':')
        || file_name.contains('\0')
    {
        return Err(crate::cmd_obs::errm("maintenance", "validate_safe_backup_zip_name", format!("[{FD_ERR_BACKUP_TX}] 非法的备份文件名: {file_name}")));
    }
    let comps: Vec<_> = Path::new(file_name).components().collect();
    if comps.len() != 1
        || !matches!(comps[0], std::path::Component::Normal(s) if s == std::ffi::OsStr::new(file_name))
    {
        return Err(crate::cmd_obs::errm("maintenance", "validate_safe_backup_zip_name", format!("[{FD_ERR_BACKUP_TX}] 非法的备份文件名: {file_name}")));
    }
    Ok(())
}

/// 删除单份历史备份快照（严格校验文件名防路径穿越与重解析点）
pub fn delete_backup_file_in(dir: &Path, file_name: &str) -> Result<String, String> {
    validate_safe_backup_zip_name(file_name)?;
    let path = dir.join(file_name);
    crate::config::ensure_no_reparse_point_in_path(&path, "删除备份文件安全校验")?;
    if !path.exists() {
        return Err(crate::cmd_obs::errm("maintenance", "delete_backup_file_in", format!("[{FD_ERR_BACKUP_TX}] 备份文件不存在: {file_name}")));
    }
    fs::remove_file(&path).map_err(|e| crate::cmd_obs::errm("maintenance", "delete_backup_file_in", format!("[{FD_ERR_BACKUP_TX}] 删除备份文件失败: {e}")))?;
    crate::logger::log_event(
        "INFO",
        "maintenance",
        "backup_deleted",
        None,
        format!("已删除单份历史备份: {file_name}"),
        None,
    );
    Ok(format!("已删除备份快照 {file_name}"))
}

/// 清空全部历史备份快照
pub fn clear_all_backups_in(dir: &Path) -> Result<usize, String> {
    let list = list_backups_in(dir);
    let mut removed = 0usize;
    for item in list {
        if fs::remove_file(&item.full_path).is_ok() {
            removed += 1;
        }
    }
    crate::logger::log_event(
        "INFO",
        "maintenance",
        "backups_cleared_all",
        None,
        format!("已清空全部历史备份快照，共删除 {removed} 份"),
        Some(serde_json::json!({ "removedCount": removed })),
    );
    Ok(removed)
}

fn prune_old_backups(dir: &Path, keep: usize) {
    let list = list_backups_in(dir);
    if list.len() <= keep {
        return;
    }
    for old in list.iter().skip(keep) {
        crate::cmd_obs::swallow_io("maintenance", "prune_old_backups", "remove_file", fs::remove_file(&old.full_path));
    }
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// 单个文件在清理/备份体系中的精确分类结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileDisposition {
    /// 纳入指定可勾选分类（第二个布尔值表示是否写入备份 ZIP）
    Category(&'static str, bool),
    /// 强制锁定保护：绝不打包、绝不删除
    Protected(&'static str),
}

/// 单个待处理文件条目
#[derive(Debug, Clone)]
struct ScannedEntry {
    abs_path: PathBuf,
    zip_name: String,
    display_hint: String,
    size_bytes: u64,
    disposition: FileDisposition,
}

/// 判断目录名是否为受保护的虚拟机镜像目录或程序本体目录
fn is_protected_dir_name(name_lower: &str, is_classic_local: bool) -> Option<&'static str> {
    if matches!(
        name_lower,
        "vm_bundles" | "claude-code-vm" | "vm" | "vms" | "virtualmachines"
    ) {
        return Some("Cowork / Claude Code 虚拟机镜像目录");
    }
    if is_classic_local
        && (name_lower.starts_with("app-")
            || matches!(name_lower, "packages" | "resources" | "locales" | "swiftshader"))
    {
        return Some("经典安装版 Claude 程序本体目录");
    }
    None
}

/// 判断目录名是否为纯可再生渲染/着色器大缓存（FIX-06 S6：移除 service worker / blob_storage / webstorage，交由 CLEAN_CAT_AUTH 彻底清除防残留账号站点数据连坐）
fn is_regenerable_cache_dir(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "cache"
            | "cache_data"
            | "code cache"
            | "gpucache"
            | "dawngraphitecache"
            | "dawnwebgpucache"
            | "grshadercache"
            | "shadercache"
            | "shared_proto_db"
            | "dictionaries"
            | "hyphen-data"
    )
}

/// BAN-02：判断目录名是否为账号绑定的本地工作会话目录（默认勾选清理并打包备份，彻底斩断跨号会话 UUID 连坐）
fn is_account_session_dir(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "local-agent-mode-sessions" | "claude-code-sessions" | "claude_code_sessions"
    )
}

/// 判断目录名是否为纯个人 MCP 配置、技能或扩展插件（默认不勾选保留防错删）
fn is_personal_mcp_or_skill_dir(name_lower: &str) -> bool {
    matches!(name_lower, "extensions" | "mcp" | "skills" | "plugins")
}

/// 对单个普通文件按所在根目录类型与相对路径做精准分类
fn classify_claude_file(
    rel_slash: &str,
    size_bytes: u64,
    is_telemetry_root: bool,
    is_classic_local: bool,
    is_claude_data_root: bool,
) -> FileDisposition {
    if is_telemetry_root {
        return FileDisposition::Category(CLEAN_CAT_TELEMETRY, true);
    }

    let lower = rel_slash.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    let file_name = segments.last().copied().unwrap_or("");

    // 1. 强保护：VM 磁盘镜像扩展名 & 经典版程序二进制本体
    if file_name.ends_with(".vhdx")
        || file_name.ends_with(".vhd")
        || file_name.ends_with(".vmdk")
        || file_name.ends_with(".iso")
        || file_name.ends_with(".qcow2")
        || (file_name.ends_with(".img") && size_bytes > 10 * 1024 * 1024)
    {
        return FileDisposition::Protected("虚拟机磁盘镜像文件");
    }
    if is_classic_local
        && (file_name == "update.exe"
            || file_name.ends_with(".exe")
            || file_name.ends_with(".dll")
            || file_name.ends_with(".pak")
            || file_name.ends_with(".nupkg")
            || file_name.starts_with("squirrel"))
    {
        return FileDisposition::Protected("经典安装版 Claude 程序本体文件");
    }

    // 2. 目录路径分类（逐段检测）
    for seg in &segments[..segments.len().saturating_sub(1)] {
        if let Some(reason) = is_protected_dir_name(seg, is_classic_local) {
            return FileDisposition::Protected(reason);
        }
        if is_account_session_dir(seg) {
            return FileDisposition::Category(CLEAN_CAT_ACCOUNT_SESSIONS, true);
        }
        if is_personal_mcp_or_skill_dir(seg) {
            return FileDisposition::Category(CLEAN_CAT_MCP_SESSIONS, true);
        }
        if is_regenerable_cache_dir(seg) {
            return FileDisposition::Category(CLEAN_CAT_CACHE, false);
        }
        if matches!(*seg, "crashpad" | "sentry" | "telemetry") {
            return FileDisposition::Category(CLEAN_CAT_TELEMETRY, true);
        }
        if *seg == "logs" {
            return FileDisposition::Category(CLEAN_CAT_LOGS, true);
        }
    }

    // 3. 精确文件名分类
    if file_name == "claude_desktop_config.json" || file_name == "mcp.json" {
        return FileDisposition::Category(CLEAN_CAT_MCP_SESSIONS, true);
    }
    if file_name.ends_with(".log") {
        return FileDisposition::Category(CLEAN_CAT_LOGS, true);
    }
    if matches!(file_name, "visited links" | "videodecodestats") {
        return FileDisposition::Category(CLEAN_CAT_CACHE, false);
    }

    // 4. 核心鉴权/指纹/数据库路径豁免 50MB 保护阈值（ACC-P0-1 + FIX-06 S6：transportsecurity / network persistent state / service worker / blob_storage / webstorage 一律归入 CLEAN_CAT_AUTH 防 HSTS/Alt-Svc/SW 连坐）
    let is_known_auth_or_fingerprint_storage = is_claude_data_root
        && matches!(
            file_name,
            "config.json" | "ant-did" | "ant-device-registry.json" | "plan-usage-history.json"
        )
        || matches!(
            file_name,
            "cookies"
                | "cookies-journal"
                | "transportsecurity"
                | "network persistent state"
                | "plan-usage-history.json"
                | "ant-did"
                | "ant-device-registry.json"
                | "dips"
                | "dips-wal"
                | "dips-shm"
                | "local state"
                | "preferences"
        )
        || segments.iter().any(|s| {
            matches!(
                *s,
                "network"
                    | "indexeddb"
                    | "local storage"
                    | "session storage"
                    | "leveldb"
                    | "service worker"
                    | "blob_storage"
                    | "webstorage"
                    | "shared dictionary"
            )
        });
    if is_known_auth_or_fingerprint_storage {
        return FileDisposition::Category(CLEAN_CAT_AUTH, true);
    }

    // 5. 未知超大单文件（> 50 MiB）自动保护，杜绝未知大镜像卡死打包或误删
    if size_bytes >= PROTECTED_LARGE_FILE_BYTES {
        return FileDisposition::Protected("超过 50 MB 的未知大文件");
    }

    // 6. 其余登录态、Cookie、Local Storage、Session Storage、Preferences、state.json 等统一归登录凭证
    FileDisposition::Category(CLEAN_CAT_AUTH, true)
}

/// 递归扫描单个根目录（严格使用 symlink_metadata + 祖先重解析点校验，严禁跟随符号链接 / NTFS Junction，且限制单根遍历上限防 DoS）
#[allow(clippy::too_many_arguments)]
fn scan_root_dir(
    src_dir: &Path,
    zip_prefix: &str,
    display_prefix: &str,
    is_telemetry_root: bool,
    is_classic_local: bool,
    is_claude_data_root: bool,
    force_category: Option<(&'static str, bool)>,
    entries_out: &mut Vec<ScannedEntry>,
    protected_reasons: &mut std::collections::BTreeSet<String>,
) {
    const MAX_SCAN_ENTRIES_PER_ROOT: usize = 100_000;
    if crate::config::ensure_no_reparse_point_in_path(src_dir, "扫描根目录安全校验失败").is_err() {
        protected_reasons.insert("符号链接 / NTFS Junction 外部目标".to_string());
        return;
    }
    let Ok(root_meta) = fs::symlink_metadata(src_dir) else {
        return;
    };
    if crate::config::is_reparse_or_symlink_meta(&root_meta) {
        protected_reasons.insert("符号链接 / NTFS Junction 外部目标".to_string());
        return;
    }
    if !root_meta.is_dir() {
        return;
    }

    let mut stack = vec![src_dir.to_path_buf()];
    let mut visited_entries = 0usize;
    while let Some(current) = stack.pop() {
        let Ok(rd) = fs::read_dir(&current) else {
            continue;
        };
        for entry in rd.flatten() {
            visited_entries += 1;
            if visited_entries > MAX_SCAN_ENTRIES_PER_ROOT {
                return;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            // 严禁跟随软链接/Junction，避免死循环或误删外部目录
            if crate::config::is_reparse_or_symlink_meta(&meta) {
                protected_reasons.insert("符号链接 / NTFS Junction 外部目标".to_string());
                continue;
            }
            if meta.is_dir() {
                let dir_name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if let Some(reason) = is_protected_dir_name(&dir_name_lower, is_classic_local) {
                    // 仅轻量估算一层/目录体积展示，绝不进入清理队列
                    let (p_cnt, p_bytes) = estimate_protected_dir_stats(&path);
                    protected_reasons.insert(reason.to_string());
                    entries_out.push(ScannedEntry {
                        abs_path: path,
                        zip_name: String::new(),
                        display_hint: format!("{display_prefix}\\{}", entry.file_name().to_string_lossy()),
                        size_bytes: p_bytes,
                        disposition: FileDisposition::Protected(reason),
                    });
                    // 仅用一条汇总记录避免遍历成千上万受保护文件拖慢扫描
                    let _ = p_cnt;
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(src_dir)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let size_bytes = meta.len();
                let disposition = if let Some((cat_id, will_backup)) = force_category {
                    FileDisposition::Category(cat_id, will_backup)
                } else {
                    classify_claude_file(
                        &rel,
                        size_bytes,
                        is_telemetry_root,
                        is_classic_local,
                        is_claude_data_root,
                    )
                };
                if let FileDisposition::Protected(reason) = disposition {
                    protected_reasons.insert(reason.to_string());
                }
                entries_out.push(ScannedEntry {
                    abs_path: path,
                    zip_name: format!("{zip_prefix}/{rel}"),
                    display_hint: format!("{display_prefix}\\{}", rel.replace('/', "\\")),
                    size_bytes,
                    disposition,
                });
            }
        }
    }
}

/// 快速统计受保护目录（如 vm_bundles）的文件数与总大小，带节点上限防止极端目录拖慢预览
fn estimate_protected_dir_stats(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    let mut visited = 0usize;
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > 2000 {
                return (files.max(1), bytes);
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                files += 1;
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (files.max(1), bytes)
}

/// 流式将单个文件写入 ZIP（严禁 read_to_end 整文件吃内存；大条目走 Stored + ZIP64 防卡顿）
fn write_file_stream_to_zip(
    zip: &mut ZipWriter<File>,
    src_path: &Path,
    zip_name: &str,
    size_bytes: u64,
) -> Result<bool, String> {
    let Ok(mut f) = File::open(src_path) else {
        return Ok(false);
    };
    let method = if size_bytes >= ZIP_STORED_THRESHOLD_BYTES {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };
    let options = if method == CompressionMethod::Deflated {
        SimpleFileOptions::default()
            .compression_method(method)
            .compression_level(Some(1))
            .large_file(true)
    } else {
        SimpleFileOptions::default()
            .compression_method(method)
            .large_file(true)
    };
    zip.start_file(zip_name, options)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "write_file_stream_to_zip", format!("[{FD_ERR_BACKUP_TX}] 写入 ZIP 条目失败: {e}")))?;
    std::io::copy(&mut f, zip)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "write_file_stream_to_zip", format!("[{FD_ERR_BACKUP_TX}] 流式写入 ZIP 数据失败: {e}")))?;
    Ok(true)
}

/// 清理已变空的子目录（绝不删除根目录自身，绝不跟随软链）
fn prune_empty_subdirs(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() || !m.is_dir() {
            continue;
        }
        prune_empty_subdirs(&p);
        crate::cmd_obs::swallow_io("maintenance", "prune_empty_subdirs", "remove_dir", fs::remove_dir(&p));
    }
}

/// 微软商店版（MSIX）单个包目录下的 LocalCache Roaming/Local 路径映射
#[derive(Debug, Clone)]
pub struct MsixClaudeRoot {
    pub package_dir_name: String,
    pub roaming: PathBuf,
    pub local: PathBuf,
}

/// 微软商店版（MSIX）额外存放 OAuth config.json 与 local-agent-mode-sessions 的 Local\Claude-Data 目录
#[derive(Debug, Clone)]
pub struct ClaudeDataExtraRoot {
    pub package_dir_name: String,
    pub dir: PathBuf,
}

/// 本机全部 Claude 数据目录根集合（经典安装版 + 微软商店 MSIX + Local\Claude-Data + CLI 遥测 + CLI 登录态与备份）
#[derive(Debug, Clone, Default)]
pub struct ClaudeDataRoots {
    pub classic_roaming: Option<PathBuf>,
    pub classic_local: Option<PathBuf>,
    pub telemetry: Option<PathBuf>,
    pub cli_claude_json: Option<PathBuf>,
    pub cli_credentials: Option<PathBuf>,
    pub cli_backups_dir: Option<PathBuf>,
    pub msix_roots: Vec<MsixClaudeRoot>,
    pub msix_claude_data: Vec<ClaudeDataExtraRoot>,
    pub classic_install_detected: bool,
}

/// 前端环境维护页只读展示的本机 Claude 目录覆盖摘要
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeDataRootsSummary {
    pub classic_detected: bool,
    pub msix_packages: Vec<String>,
    pub telemetry_exists: bool,
}

/// 探测本机实际存在的 Claude 目录类型（经典 Electron / 微软商店 MSIX / 离线遥测）
pub fn inspect_claude_data_roots_summary() -> ClaudeDataRootsSummary {
    let roots = discover_claude_data_roots();
    let classic_detected = roots.classic_install_detected
        || roots
            .classic_roaming
            .as_ref()
            .map(|p| p.exists())
            .unwrap_or(false)
        || roots
            .classic_local
            .as_ref()
            .map(|p| p.exists())
            .unwrap_or(false);
    let mut pkg_set: std::collections::BTreeSet<String> = roots
        .msix_roots
        .into_iter()
        .map(|m| m.package_dir_name)
        .collect();
    for extra in roots.msix_claude_data {
        pkg_set.insert(extra.package_dir_name);
    }
    let msix_packages = pkg_set.into_iter().collect();
    let telemetry_exists = roots
        .telemetry
        .as_ref()
        .map(|p| p.exists())
        .unwrap_or(false);
    ClaudeDataRootsSummary {
        classic_detected,
        msix_packages,
        telemetry_exists,
    }
}

/// 统一发现本机全部 Claude 污染/配置数据目录（兼容传统安装版、微软商店 MSIX LocalCache 与 Local\Claude-Data，绝不碰 WindowsApps 与经典版程序本体）
pub fn discover_claude_data_roots() -> ClaudeDataRoots {
    discover_claude_data_roots_from(
        dirs::config_dir().as_deref(),
        dirs::data_local_dir().as_deref(),
        dirs::home_dir().as_deref(),
    )
}

pub fn discover_claude_data_roots_from(
    config_dir: Option<&Path>,
    data_local_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> ClaudeDataRoots {
    let classic_roaming = config_dir.map(|d| d.join("Claude"));
    let classic_local = data_local_dir.map(|d| d.join("Claude"));
    // P0-1：严禁直接信任原始 CLAUDE_CONFIG_DIR，强制复用全仓唯一安全目录校验原语（拦截系统目录 / UNC / .. / NTFS Junction）
    let custom_cli_dir = std::env::var("CLAUDE_CONFIG_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| crate::config::is_safe_claude_config_dir(p));
    let cli_root = custom_cli_dir
        .clone()
        .or_else(|| home_dir.map(|h| h.join(".claude")));
    let telemetry = cli_root.as_ref().map(|d| d.join("telemetry"));
    let cli_claude_json = custom_cli_dir
        .as_ref()
        .map(|d| d.join(".claude.json"))
        .filter(|p| p.exists())
        .or_else(|| home_dir.map(|h| h.join(".claude.json")));
    let cli_credentials = cli_root.as_ref().map(|d| d.join(".credentials.json"));
    let cli_backups_dir = cli_root.as_ref().map(|d| d.join("backups"));
    let mut msix_roots = Vec::new();
    let mut msix_claude_data = Vec::new();
    let mut classic_install_detected = false;

    if let Some(local_base) = data_local_dir {
        if local_base.join("AnthropicClaude").join("Claude.exe").exists()
            || local_base.join("Claude").join("Update.exe").exists()
        {
            classic_install_detected = true;
        }
        let packages = local_base.join("Packages");
        if let Ok(entries) = fs::read_dir(packages) {
            for e in entries.flatten() {
                let pkg_name = e.file_name().to_string_lossy().to_string();
                let lower = pkg_name.to_lowercase();
                // 严格匹配 Anthropic / Claude Desktop MSIX 官方包名并排除本工具或第三方同名工具，防误删无关 UWP 数据
                let is_official_claude_pkg = !lower.contains("fdtools")
                    && !lower.contains("claude-guard")
                    && !lower.contains("claudeguard")
                    && (lower.starts_with("claude_")
                        || lower.starts_with("anthropic")
                        || lower.contains("pzs8sxrjxfjjc")
                        || lower.contains("anthropicclaude"));
                if is_official_claude_pkg {
                    let roaming = e
                        .path()
                        .join("LocalCache")
                        .join("Roaming")
                        .join("Claude");
                    let local = e
                        .path()
                        .join("LocalCache")
                        .join("Local")
                        .join("Claude");
                    if roaming.exists() || local.exists() {
                        msix_roots.push(MsixClaudeRoot {
                            package_dir_name: pkg_name.clone(),
                            roaming,
                            local,
                        });
                    }
                    // ACC-P0-1 + BAN-02：同步纳入 MSIX LocalState / RoamingState / TempState 以及 AC\INetCookies / AC\INetCache 容器，杜绝跨号指纹残留
                    for sub_state in ["LocalState", "RoamingState", "TempState"] {
                        let st_dir = e.path().join(sub_state);
                        if st_dir.is_dir() {
                            msix_claude_data.push(ClaudeDataExtraRoot {
                                package_dir_name: format!("{pkg_name}__{sub_state}"),
                                dir: st_dir,
                            });
                        }
                    }
                    for (ac_sub, tag) in [
                        ("INetCookies", "AC_INetCookies"),
                        ("INetCache", "AC_INetCache"),
                    ] {
                        let ac_dir = e.path().join("AC").join(ac_sub);
                        if ac_dir.is_dir() {
                            msix_claude_data.push(ClaudeDataExtraRoot {
                                package_dir_name: format!("{pkg_name}__{tag}"),
                                dir: ac_dir,
                            });
                        }
                    }
                }
            }
        }
        let claude_data_dir = local_base.join("Claude-Data");
        if let Ok(entries) = fs::read_dir(&claude_data_dir) {
            let mut has_root_level_files = false;
            for e in entries.flatten() {
                let pkg_name = e.file_name().to_string_lossy().to_string();
                let lower = pkg_name.to_lowercase();
                let p = e.path();
                if p.is_dir() {
                    if lower.contains("claude") || lower.contains("anthropic") {
                        msix_claude_data.push(ClaudeDataExtraRoot {
                            package_dir_name: pkg_name,
                            dir: p,
                        });
                    }
                } else if p.is_file() {
                    has_root_level_files = true;
                }
            }
            // ACC-P0-1：若 %LOCALAPPDATA%\Claude-Data 根目录直接落盘了 ant-did / ant-device-registry.json 等文件，纳入扫描
            if has_root_level_files {
                msix_claude_data.push(ClaudeDataExtraRoot {
                    package_dir_name: "__root_files__".into(),
                    dir: claude_data_dir,
                });
            }
        }
    }
    msix_roots.sort_by(|a, b| a.package_dir_name.cmp(&b.package_dir_name));
    msix_claude_data.sort_by(|a, b| a.package_dir_name.cmp(&b.package_dir_name));

    ClaudeDataRoots {
        classic_roaming,
        classic_local,
        telemetry,
        cli_claude_json,
        cli_credentials,
        cli_backups_dir,
        msix_roots,
        msix_claude_data,
        classic_install_detected,
    }
}

/// 扫描全部根目录并返回所有已分类条目与保护原因集合
fn scan_all_claude_roots(
    roots: &ClaudeDataRoots,
) -> (Vec<ScannedEntry>, std::collections::BTreeSet<String>) {
    let mut entries = Vec::new();
    let mut protected_reasons = std::collections::BTreeSet::new();

    if let Some(p) = roots.classic_roaming.as_deref() {
        scan_root_dir(
            p,
            "roaming",
            "%APPDATA%\\Claude",
            false,
            false,
            false,
            None,
            &mut entries,
            &mut protected_reasons,
        );
    }
    if let Some(p) = roots.classic_local.as_deref() {
        scan_root_dir(
            p,
            "local",
            "%LOCALAPPDATA%\\Claude",
            false,
            true,
            false,
            None,
            &mut entries,
            &mut protected_reasons,
        );
    }
    if let Some(p) = roots.telemetry.as_deref() {
        scan_root_dir(
            p,
            "telemetry",
            "~\\.claude\\telemetry",
            true,
            false,
            false,
            None,
            &mut entries,
            &mut protected_reasons,
        );
    }
    // 扫描可选 CLI 登录态与历史旧号备份（cli_auth_and_backups，清理前强制 ZIP 原子备份）
    if let Some(p) = roots.cli_claude_json.as_deref() {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                entries.push(ScannedEntry {
                    abs_path: p.to_path_buf(),
                    zip_name: "cli/.claude.json".to_string(),
                    display_hint: "~\\.claude.json (清除账号与设备指纹)".to_string(),
                    size_bytes: meta.len(),
                    disposition: FileDisposition::Category(CLEAN_CAT_CLI_AUTH, true),
                });
            }
        }
        // ACC-P0-1：同步扫描 $HOME/.claude.json.backup* 残留旧号备份文件
        if let Some(home) = p.parent() {
            if let Ok(rd) = fs::read_dir(home) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if !fname.starts_with(".claude.json.backup") {
                        continue;
                    }
                    let bp = ent.path();
                    if let Ok(meta) = fs::symlink_metadata(&bp) {
                        if !meta.file_type().is_symlink() && meta.is_file() {
                            entries.push(ScannedEntry {
                                abs_path: bp,
                                zip_name: format!("cli/{fname}"),
                                display_hint: format!("~\\{fname}"),
                                size_bytes: meta.len(),
                                disposition: FileDisposition::Category(CLEAN_CAT_CLI_AUTH, true),
                            });
                        }
                    }
                }
            }
        }
    }
    if let Some(p) = roots.cli_credentials.as_deref() {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if !meta.file_type().is_symlink() && meta.is_file() {
                entries.push(ScannedEntry {
                    abs_path: p.to_path_buf(),
                    zip_name: "cli/.claude/.credentials.json".to_string(),
                    display_hint: "~\\.claude\\.credentials.json".to_string(),
                    size_bytes: meta.len(),
                    disposition: FileDisposition::Category(CLEAN_CAT_CLI_AUTH, true),
                });
            }
        }
        // ACC-P0-1 + R2-P1-8 + BAN-02：同步扫描 ~/.claude/{debug,cache,statsig,session-env} 归入 CLEAN_CAT_CLI_AUTH；
        // 扫描 ~/.claude/{projects,todos,plans,shell-snapshots,ide} 与 history.jsonl 归入 CLEAN_CAT_ACCOUNT_SESSIONS（默认勾选且入 ZIP 备份）
        if let Some(dot_claude) = p.parent() {
            for sub in ["debug", "cache", "statsig", "session-env"] {
                let sub_dir = dot_claude.join(sub);
                if sub_dir.is_dir() {
                    scan_root_dir(
                        &sub_dir,
                        &format!("cli/.claude/{sub}"),
                        &format!("~\\.claude\\{sub}"),
                        false,
                        false,
                        false,
                        Some((CLEAN_CAT_CLI_AUTH, true)),
                        &mut entries,
                        &mut protected_reasons,
                    );
                }
            }
            for sess_sub in ["projects", "todos", "plans", "shell-snapshots", "ide"] {
                let sub_dir = dot_claude.join(sess_sub);
                if sub_dir.is_dir() {
                    scan_root_dir(
                        &sub_dir,
                        &format!("cli/.claude/{sess_sub}"),
                        &format!("~\\.claude\\{sess_sub}"),
                        false,
                        false,
                        false,
                        Some((CLEAN_CAT_ACCOUNT_SESSIONS, true)),
                        &mut entries,
                        &mut protected_reasons,
                    );
                }
            }
            let hist_jsonl = dot_claude.join("history.jsonl");
            if let Ok(hmeta) = fs::symlink_metadata(&hist_jsonl) {
                if !hmeta.file_type().is_symlink() && hmeta.is_file() {
                    entries.push(ScannedEntry {
                        abs_path: hist_jsonl,
                        zip_name: "cli/.claude/history.jsonl".to_string(),
                        display_hint: "~\\.claude\\history.jsonl".to_string(),
                        size_bytes: hmeta.len(),
                        disposition: FileDisposition::Category(CLEAN_CAT_ACCOUNT_SESSIONS, true),
                    });
                }
            }
        }
    }
    if let Some(backups_dir) = roots.cli_backups_dir.as_deref() {
        if let Ok(rd) = fs::read_dir(backups_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy().to_string();
                entries.push(ScannedEntry {
                    abs_path: p,
                    zip_name: format!("cli/.claude/backups/{fname}"),
                    display_hint: format!("~\\.claude\\backups\\{fname}"),
                    size_bytes: meta.len(),
                    disposition: FileDisposition::Category(CLEAN_CAT_CLI_AUTH, true),
                });
            }
        }
    }
    for m in &roots.msix_roots {
        if m.roaming.exists() {
            scan_root_dir(
                &m.roaming,
                &format!("msix/{}/roaming", m.package_dir_name),
                &format!("MSIX\\{}\\Roaming\\Claude", m.package_dir_name),
                false,
                false,
                false,
                None,
                &mut entries,
                &mut protected_reasons,
            );
        }
        if m.local.exists() {
            scan_root_dir(
                &m.local,
                &format!("msix/{}/local", m.package_dir_name),
                &format!("MSIX\\{}\\Local\\Claude", m.package_dir_name),
                false,
                false,
                false,
                None,
                &mut entries,
                &mut protected_reasons,
            );
        }
    }
    for extra in &roots.msix_claude_data {
        if !extra.dir.exists() {
            continue;
        }
        if extra.package_dir_name == "__root_files__" {
            // 仅扫描 Claude-Data 根级直落文件（如 ant-did / ant-device-registry.json），避免重复遍历子目录
            if let Ok(rd) = fs::read_dir(&extra.dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        continue;
                    }
                    let fname = ent.file_name().to_string_lossy().to_string();
                    let disp = classify_claude_file(&fname, meta.len(), false, false, true);
                    if let FileDisposition::Protected(reason) = disp {
                        protected_reasons.insert(reason.to_string());
                        continue;
                    }
                    entries.push(ScannedEntry {
                        abs_path: p,
                        zip_name: format!("claude-data-root/{fname}"),
                        display_hint: format!("%LOCALAPPDATA%\\Claude-Data\\{fname}"),
                        size_bytes: meta.len(),
                        disposition: disp,
                    });
                }
            }
        } else {
            let forced_cat = if extra.package_dir_name.ends_with("__AC_INetCookies") {
                Some((CLEAN_CAT_AUTH, true))
            } else if extra.package_dir_name.ends_with("__AC_INetCache") {
                Some((CLEAN_CAT_CACHE, false))
            } else {
                None
            };
            scan_root_dir(
                &extra.dir,
                &format!("claude-data/{}", extra.package_dir_name),
                &format!("%LOCALAPPDATA%\\Claude-Data\\{}", extra.package_dir_name),
                false,
                false,
                true,
                forced_cat,
                &mut entries,
                &mut protected_reasons,
            );
        }
    }

    (entries, protected_reasons)
}

/// 只读汇总桌面端与 CLI 当前识别到的脱敏账号摘要，供清理弹窗逐项展示（用户可据此决定是否取消勾选保留某端账号）
fn inspect_cleanup_account_summaries(roots: &ClaudeDataRoots) -> (Option<String>, Option<String>) {
    let mut desktop_roots = Vec::new();
    if let Some(ref p) = roots.classic_roaming {
        if p.exists() {
            desktop_roots.push(crate::account_audit::local_scan::DesktopDataRoot {
                kind: "RoamingAppData".into(),
                dir: p.clone(),
            });
        }
    }
    if let Some(ref p) = roots.classic_local {
        if p.exists() {
            desktop_roots.push(crate::account_audit::local_scan::DesktopDataRoot {
                kind: "LocalAppData".into(),
                dir: p.clone(),
            });
        }
    }
    for m in &roots.msix_roots {
        if m.roaming.exists() {
            desktop_roots.push(crate::account_audit::local_scan::DesktopDataRoot {
                kind: format!("MSIX-Roaming({})", m.package_dir_name),
                dir: m.roaming.clone(),
            });
        }
        if m.local.exists() {
            desktop_roots.push(crate::account_audit::local_scan::DesktopDataRoot {
                kind: format!("MSIX-Local({})", m.package_dir_name),
                dir: m.local.clone(),
            });
        }
    }
    for extra in &roots.msix_claude_data {
        if extra.dir.exists() {
            desktop_roots.push(crate::account_audit::local_scan::DesktopDataRoot {
                kind: format!("Claude-Data({})", extra.package_dir_name),
                dir: extra.dir.clone(),
            });
        }
    }

    let cli_dir = roots
        .cli_credentials
        .as_deref()
        .and_then(|p| p.parent())
        .or_else(|| roots.cli_backups_dir.as_deref().and_then(|p| p.parent()))
        .map(Path::to_path_buf);

    let ctx = crate::account_audit::local_scan::ProfileContext {
        profile_id: "default".into(),
        cli_config_dir: cli_dir,
        claude_json_path: roots.cli_claude_json.clone(),
        desktop_data_dirs: desktop_roots,
        expected_geo: None,
        bound_proxy_port: None,
        scan_system_env: false,
    };
    let local = crate::account_audit::local_scan::scan_local_profile(&ctx);
    let known = crate::account_audit::load_known_accounts_map(
        &crate::account_audit::default_audit_cache_path(),
    );

    let desktop_summary = if !local.desktop.org_id_prefixes.is_empty() {
        let labels: Vec<String> = local
            .desktop
            .org_id_prefixes
            .iter()
            .map(|o| crate::account_audit::format_org_account_label(o, &local, &known))
            .collect();
        Some(format!("当前桌面端账号：{}", labels.join(" / ")))
    } else {
        Some("当前桌面端：未检测到本地登录态或组织残留".into())
    };

    let mut cli_parts: Vec<String> = Vec::new();
    if let Some(ref cli_org) = local.claude_json.org_uuid_prefix8 {
        cli_parts.push(crate::account_audit::format_org_account_label(
            cli_org, &local, &known,
        ));
    } else if local.credentials.exists {
        cli_parts.push("已检测到 .credentials.json 登录凭据".into());
    }
    for b in &local.hygiene.backup_accounts {
        let same_as_cur = local
            .claude_json
            .org_uuid_prefix8
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case(&b.org_prefix))
            .unwrap_or(false);
        if !same_as_cur {
            let label = match (&b.email_masked, &b.plan_label) {
                (Some(em), Some(pl)) => format!("旧备份 {em} ({pl} · {})", b.org_prefix),
                (Some(em), None) => format!("旧备份 {em} ({})", b.org_prefix),
                _ => format!("旧备份 org {}", b.org_prefix),
            };
            cli_parts.push(label);
        }
    }
    let cli_summary = if !cli_parts.is_empty() {
        let mut flags: Vec<String> = Vec::new();
        if local.credentials.exists && local.credentials.is_expired == Some(true) {
            flags.push("凭据已失效".into());
        }
        if local.claude_json.internal_account_mismatch {
            flags.push("含跨号旧缓存".into());
        }
        if local.hygiene.backup_file_count > 0 {
            flags.push(format!("含 {} 份历史备份", local.hygiene.backup_file_count));
        }
        let extra = if flags.is_empty() {
            String::new()
        } else {
            format!(" · {}", flags.join(" · "))
        };
        Some(format!("当前 CLI 账号：{}{}", cli_parts.join("；"), extra))
    } else if local.hygiene.backup_file_count > 0 {
        Some(format!(
            "当前 CLI：未登录，但含 {} 份历史旧备份",
            local.hygiene.backup_file_count
        ))
    } else {
        Some("当前 CLI：未检测到登录态或历史备份".into())
    };

    (desktop_summary, cli_summary)
}

/// 预览清理与备份分项清单（用于清理前透明弹窗展示，纯只读、毫秒级）
pub fn preview_claude_cleanup_plan_with_roots(
    roots: &ClaudeDataRoots,
    active_claude_procs: u32,
) -> CleanupPlanPreview {
    let started = std::time::Instant::now();
    let (entries, protected_reasons) = scan_all_claude_roots(roots);
    let (desktop_acct_summary, cli_acct_summary) = inspect_cleanup_account_summaries(roots);

    let mut detected_install_modes = Vec::new();
    if !roots.msix_roots.is_empty() || !roots.msix_claude_data.is_empty() {
        detected_install_modes.push("微软商店 MSIX 版".to_string());
    }
    if roots.classic_install_detected
        || roots.classic_roaming.as_ref().is_some_and(|p| p.exists())
        || roots.classic_local.as_ref().is_some_and(|p| p.exists())
    {
        detected_install_modes.push("经典安装版 (Roaming/Local)".to_string());
    }
    if roots.telemetry.as_ref().is_some_and(|p| p.exists())
        || roots.cli_claude_json.as_ref().is_some_and(|p| p.exists())
        || roots.cli_credentials.as_ref().is_some_and(|p| p.exists())
    {
        detected_install_modes.push("Claude Code CLI".to_string());
    }
    if detected_install_modes.is_empty() {
        detected_install_modes.push("暂未检测到本地数据目录".to_string());
    }

    let specs: &[(&str, &str, &str, bool, bool)] = &[
        (
            CLEAN_CAT_AUTH,
            "桌面端登录态、Cookie 与 OAuth 凭证",
            "清除后立即退出本地桌面端登录态（Cookies / Local Storage / Session Storage / OAuth config.json）；若需保留桌面端账号请取消勾选。",
            true,
            true,
        ),
        (
            CLEAN_CAT_CLI_AUTH,
            "CLI 登录态与历史旧号备份（~/.claude）",
            "默认勾选保障本机环境彻底干净：先 ZIP 备份后清除 ~/.claude.json 的 oauthAccount、.credentials.json 与 backups/；若需保留此 CLI 账号请取消勾选。",
            true,
            true,
        ),
        (
            CLEAN_CAT_ACCOUNT_SESSIONS,
            "账号绑定会话历史与项目记录",
            "默认勾选防换号连坐（清理前自动打包入 ZIP）：清除桌面端 local-agent-mode-sessions 及 CLI ~/.claude/{projects,todos,plans,shell-snapshots,ide,history.jsonl}。",
            true,
            true,
        ),
        (
            CLEAN_CAT_LOGS,
            "本地运行日志与风控记录",
            "清除旧的 main.log / window.log，避免历史 403/429 与旧账号 orgId 持续触发单号锁和日志报警。",
            true,
            true,
        ),
        (
            CLEAN_CAT_TELEMETRY,
            "离线遥测与崩溃上报队列",
            "清空断网期间暂存的遥测事件与 Crashpad，防止恢复联网后补传异常日志给 Anthropic。",
            true,
            true,
        ),
        (
            CLEAN_CAT_CACHE,
            "浏览器内核临时缓存（可再生）",
            "Cache / Code Cache / GPUCache / Service Worker 等网页渲染缓存，不打包可避免卡死，重启自动重建。",
            true,
            false,
        ),
        (
            CLEAN_CAT_MCP_SESSIONS,
            "个人 MCP 配置与技能插件",
            "仅包含 claude_desktop_config.json（MCP 服务器配置）及 skills / plugins / extensions 个人扩展，默认保留防错删。",
            false,
            true,
        ),
    ];

    let mut categories = Vec::with_capacity(specs.len());
    for &(id, title, description, default_selected, will_backup) in specs {
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        let mut samples = Vec::new();
        for e in &entries {
            if let FileDisposition::Category(cid, _) = e.disposition {
                if cid == id {
                    file_count += 1;
                    total_bytes = total_bytes.saturating_add(e.size_bytes);
                    if samples.len() < 3 && !samples.contains(&e.display_hint) {
                        samples.push(e.display_hint.clone());
                    }
                }
            }
        }
        let account_summary = if id == CLEAN_CAT_AUTH {
            desktop_acct_summary.clone()
        } else if id == CLEAN_CAT_CLI_AUTH {
            cli_acct_summary.clone()
        } else {
            None
        };
        categories.push(CleanupCategoryPreview {
            id: id.to_string(),
            title: title.to_string(),
            description: description.to_string(),
            default_selected,
            will_backup,
            file_count,
            total_bytes,
            size_label: format_size(total_bytes),
            sample_paths: samples,
            account_summary,
        });
    }

    let mut prot_files = 0usize;
    let mut prot_bytes = 0u64;
    for e in &entries {
        if matches!(e.disposition, FileDisposition::Protected(_)) {
            prot_files += 1;
            prot_bytes = prot_bytes.saturating_add(e.size_bytes);
        }
    }
    let mut reasons: Vec<String> = protected_reasons.into_iter().collect();
    if reasons.is_empty() {
        reasons.push("WindowsApps 程序本体 · 经典版程序文件 · 项目代码与云端对话".to_string());
    }

    CleanupPlanPreview {
        detected_install_modes,
        active_claude_procs,
        categories,
        protected: ProtectedSummary {
            file_count: prot_files,
            total_bytes: prot_bytes,
            size_label: format_size(prot_bytes),
            reasons,
        },
        scanned_ms: started.elapsed().as_millis() as u64,
    }
}

/// 对本机真实目录执行清理前透明清单预扫描
pub fn preview_claude_cleanup_plan() -> CleanupPlanPreview {
    let roots = discover_claude_data_roots();
    let procs = list_claude_processes().len() as u32;
    preview_claude_cleanup_plan_with_roots(&roots, procs)
}

/// 原子创建带唯一时间戳与来源类型（clean / pre-restore / manual）的 ZIP 快照（流式直写、自动跳过大缓存/VM 镜像/软链）
pub fn create_snapshot_zip_with_roots(
    bdir: &Path,
    kind: &str,
    roots: &ClaudeDataRoots,
) -> Result<BackupInfo, String> {
    create_snapshot_zip_for_categories(bdir, kind, roots, None)
}

/// 按可选分类集合原子创建 ZIP 快照（仅打包 `will_backup == true` 且非受保护文件，流式写入零 OOM）
/// RAII 临时文件守卫：未 commit 前提前返回/错误时自动删除残留 `.tmp`
struct TempFileGuard(Option<PathBuf>);
impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            crate::cmd_obs::swallow_io("maintenance", "tempdir_guard_drop", "remove_file", fs::remove_file(p));
        }
    }
}

/// RAII 临时目录守卫：无论解压或写回成功与否，退出作用域均安全清理 `.restore-staging-*`（绝不沿 NTFS Junction 递归删外部文件）
struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.0) {
            if crate::config::is_reparse_or_symlink_meta(&meta) {
                return;
            }
        }
        crate::cmd_obs::swallow("maintenance", "tempdir_guard_drop", "remove_dir_contents_safe", crate::config::remove_dir_contents_safe(&self.0));
        crate::cmd_obs::swallow_io("maintenance", "tempdir_guard_drop", "remove_dir", fs::remove_dir(&self.0));
    }
}

static RESTORE_STAGING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// 校验备份 ZIP 中的 MSIX / Claude-Data 包目录名：
/// - 必须为单一安全普通目录名（拒绝 `.` / `..` / 路径分隔符 / `:` 等字符）；
/// - 必须匹配 Claude / Anthropic 包名白名单（与 `discover_desktop_data_dirs` 同源，杜绝覆盖任意其他 UWP 应用目录）。
pub(crate) fn is_allowed_claude_package_dir_name(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
    {
        return false;
    }
    let mut comps = Path::new(name).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    ) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    lower.starts_with("claude_") || lower.contains("anthropic") || lower.contains("claude")
}

fn create_snapshot_zip_for_categories(
    bdir: &Path,
    kind: &str,
    roots: &ClaudeDataRoots,
    selected_categories: Option<&std::collections::HashSet<String>>,
) -> Result<BackupInfo, String> {
    create_snapshot_zip_for_categories_inner(bdir, kind, roots, selected_categories)
        .map(|(info, _)| info)
}

fn create_snapshot_zip_for_categories_inner(
    bdir: &Path,
    kind: &str,
    roots: &ClaudeDataRoots,
    selected_categories: Option<&std::collections::HashSet<String>>,
) -> Result<(BackupInfo, std::collections::HashSet<PathBuf>), String> {
    let started = std::time::Instant::now();
    fs::create_dir_all(bdir)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "create_snapshot_zip_for_categories_inner", format!("[{FD_ERR_BACKUP_TX}] 创建备份目录失败: {e}")))?;

    let (entries, protected_reasons) = scan_all_claude_roots(roots);
    let scan_ms = started.elapsed().as_millis() as u64;

    // BAN-02：凡包含登录鉴权/指纹的快照（无论 clean / manual / pre-restore），统一扫描日志尾段（兼容 >4MB 与转义 JSON）并联动检查审计缓存中的封号实证，防止借 manual 备份还原绕过污染拦截
    let includes_auth_entries = selected_categories
        .map(|sel| sel.contains(CLEAN_CAT_AUTH) || sel.contains(CLEAN_CAT_CLI_AUTH))
        .unwrap_or(true);
    let log_has_ban = entries.iter().any(|e| {
        if !matches!(e.disposition, FileDisposition::Category(CLEAN_CAT_LOGS, _)) {
            return false;
        }
        let fname_low = e
            .abs_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if fname_low.starts_with("mcp") {
            return false;
        }
        crate::account_audit::local_scan::read_tail_shared(&e.abs_path, 2 * 1024 * 1024)
            .map(|tail| {
                let unescaped = tail.replace("\\\"", "\"");
                unescaped
                    .lines()
                    .any(crate::account_audit::disambiguate::is_confirmed_ban_log_line)
            })
            .unwrap_or(false)
    });
    let cache_has_ban = if includes_auth_entries && bdir == backups_dir() {
        let local_ctx =
            crate::account_audit::local_scan::ProfileContext::default_local(None, None, None);
        let local_probe = crate::account_audit::local_scan::scan_local_profile(&local_ctx);
        let mut active_orgs: Vec<String> = local_probe.desktop.org_id_prefixes.clone();
        if let Some(ref o) = local_probe.claude_json.org_uuid_prefix8 {
            if !active_orgs.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                active_orgs.push(o.clone());
            }
        }
        crate::account_audit::has_cached_ban_evidence_for_orgs(
            &crate::account_audit::default_audit_cache_path(),
            &active_orgs,
        )
    } else {
        false
    };
    let is_contaminated = includes_auth_entries && (log_has_ban || cache_has_ban);
    let effective_kind = if is_contaminated {
        if kind == "clean" {
            "clean-contaminated".to_string()
        } else {
            format!("{kind}-contaminated")
        }
    } else {
        kind.to_string()
    };

    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S-%3f");
    let file_name = format!("claude-backup-{effective_kind}-{ts}.zip");
    let final_path = bdir.join(&file_name);
    let (tmp_path, file) = crate::config::create_unique_temp_file_safe(
        bdir,
        &file_name,
        &format!("[{FD_ERR_BACKUP_TX}] 创建临时备份 ZIP 失败"),
    )?;
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let mut zip = ZipWriter::new(file);

    let mut total_files = 0usize;
    let mut skipped_cache_files = 0usize;
    let mut skipped_protected_files = 0usize;
    let mut skipped_budget_files = 0usize;
    let mut archived_uncompressed_bytes = 0u64;
    let mut archived_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut msix_pkgs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // 优先保障核心鉴权与个人 MCP 配置 100% 入包可还原，其次日志/遥测，最后大体积会话流水（同优先级按体积从小到大保留更多会话）
    let mut ordered_indices: Vec<usize> = (0..entries.len()).collect();
    ordered_indices.sort_by_key(|&idx| {
        let prio = match entries[idx].disposition {
            FileDisposition::Category(CLEAN_CAT_AUTH | CLEAN_CAT_CLI_AUTH, _) => 0u8,
            FileDisposition::Category(CLEAN_CAT_MCP_SESSIONS, _) => 1u8,
            FileDisposition::Category(CLEAN_CAT_LOGS | CLEAN_CAT_TELEMETRY, _) => 2u8,
            FileDisposition::Category(_, _) => 3u8,
            FileDisposition::Protected(_) => 4u8,
        };
        (prio, entries[idx].size_bytes)
    });

    let total_budget_cap =
        MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(ZIP_BUDGET_SAFETY_HEADROOM_BYTES);

    for idx in ordered_indices {
        let e = &entries[idx];
        match e.disposition {
            FileDisposition::Protected(_) => {
                skipped_protected_files += 1;
            }
            FileDisposition::Category(cid, will_backup) => {
                if let Some(sel) = selected_categories {
                    if !sel.contains(cid) {
                        continue;
                    }
                }
                if !will_backup {
                    skipped_cache_files += 1;
                    continue;
                }
                let actual_len = fs::metadata(&e.abs_path)
                    .map(|m| m.len())
                    .unwrap_or(e.size_bytes);
                let is_critical_auth = cid == CLEAN_CAT_AUTH || cid == CLEAN_CAT_CLI_AUTH;
                let exceeds_budget = actual_len > MAX_ZIP_SINGLE_FILE_BYTES
                    || total_files.saturating_add(2) >= MAX_ZIP_ENTRIES
                    || archived_uncompressed_bytes.saturating_add(actual_len) > total_budget_cap;
                if exceeds_budget {
                    skipped_budget_files += 1;
                    if !is_critical_auth {
                        // 超出 ZIP 安全解压硬预算的非核心历史流水（如数 GB 的 .jsonl 会话记录）跳过入包防造出无法还原的死包，但允许下游按用户勾选正常清理防连坐
                        archived_paths.insert(e.abs_path.clone());
                    }
                    continue;
                }
                if write_file_stream_to_zip(&mut zip, &e.abs_path, &e.zip_name, actual_len)? {
                    total_files += 1;
                    archived_uncompressed_bytes =
                        archived_uncompressed_bytes.saturating_add(actual_len);
                    archived_paths.insert(e.abs_path.clone());
                    if let Some(rest) = e.zip_name.strip_prefix("msix/") {
                        if let Some(pkg) = rest.split('/').next() {
                            msix_pkgs.insert(pkg.to_string());
                        }
                    } else if let Some(rest) = e.zip_name.strip_prefix("claude-data/") {
                        if let Some(pkg) = rest.split('/').next() {
                            msix_pkgs.insert(pkg.to_string());
                        }
                    }
                }
            }
        }
    }

    let manifest = serde_json::json!({
        "magic": DIAG_MANIFEST_MAGIC,
        "magicHex": DIAG_MANIFEST_MAGIC_HEX,
        "kind": effective_kind,
        "contaminated": is_contaminated,
        "createdAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "archivedFiles": total_files,
        "archivedUncompressedBytes": archived_uncompressed_bytes,
        "skippedCacheFiles": skipped_cache_files,
        "skippedProtectedFiles": skipped_protected_files,
        "skippedBudgetFiles": skipped_budget_files,
        "protectedReasons": protected_reasons.into_iter().collect::<Vec<_>>(),
        "msixPackages": msix_pkgs.into_iter().collect::<Vec<_>>(),
    });
    let manifest_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zip.start_file("backup-manifest.json", manifest_opts)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "create_snapshot_zip_for_categories_inner", format!("[{FD_ERR_BACKUP_TX}] 写入备份清单失败: {e}")))?;
    zip.write_all(manifest.to_string().as_bytes())
        .map_err(|e| crate::cmd_obs::errm("maintenance", "create_snapshot_zip_for_categories_inner", format!("[{FD_ERR_BACKUP_TX}] 写入备份清单内容失败: {e}")))?;
    zip.finish()
        .map_err(|e| crate::cmd_obs::errm("maintenance", "create_snapshot_zip_for_categories_inner", format!("[{FD_ERR_BACKUP_TX}] 封存 ZIP 快照失败: {e}")))?;

    crate::config::atomic_replace_file_safe(
        &tmp_path,
        &final_path,
        &format!("[{FD_ERR_BACKUP_TX}] 原子提交备份快照失败"),
    )?;
    tmp_guard.disarm();

    prune_old_backups(bdir, MAX_BACKUP_RETENTION);

    let now_dt = chrono::Local::now();
    let size_bytes = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
    crate::logger::log_event(
        "INFO",
        "maintenance",
        "snapshot_zip_created",
        Some(started.elapsed().as_millis() as u64),
        format!(
            "快照打包完成 kind={kind} file={file_name} archived={total_files} skipped_cache={skipped_cache_files} skipped_protected={skipped_protected_files} size={} (scan={}ms total={}ms)",
            format_size(size_bytes),
            scan_ms,
            started.elapsed().as_millis()
        ),
        None,
    );
    Ok((
        BackupInfo {
            kind: effective_kind.to_string(),
            file_name,
            full_path: final_path.to_string_lossy().to_string(),
            created_at: now_dt.format("%Y-%m-%d %H:%M:%S").to_string(),
            created_ts: now_dt.timestamp_millis(),
            size_bytes,
            size_label: format_size(size_bytes),
        },
        archived_paths,
    ))
}

/// 原子创建带唯一时间戳与来源类型（clean / pre-restore / manual）的 ZIP 快照（向后兼容旧签名）
pub fn create_snapshot_zip(
    bdir: &Path,
    kind: &str,
    roaming: Option<&Path>,
    local: Option<&Path>,
    telemetry: Option<&Path>,
) -> Result<BackupInfo, String> {
    let roots = ClaudeDataRoots {
        classic_roaming: roaming.map(Path::to_path_buf),
        classic_local: local.map(Path::to_path_buf),
        telemetry: telemetry.map(Path::to_path_buf),
        ..Default::default()
    };
    create_snapshot_zip_with_roots(bdir, kind, &roots)
}

/// 强杀进程并等待完全退出释放文件锁 → 按用户勾选分类原子 ZIP 备份 → 精准清理已勾选项（不碰未勾选项、VM 镜像、程序本体与软链外部目标）
pub fn backup_and_clean_claude_dirs_selected(
    selected_categories: Option<&[String]>,
) -> Result<BackupInfo, String> {
    backup_and_clean_claude_dirs_selected_with_options(selected_categories, false)
}

/// BAN-02：通过 Win32 `advapi32.dll` 清理 Windows 凭据管理器中残留的 Claude / Anthropic Generic OAuth 令牌
#[cfg(windows)]
fn purge_claude_win32_generic_credentials() -> usize {
    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written_low: u32,
        last_written_high: u32,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut core::ffi::c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn CredEnumerateW(
            filter: *const u16,
            flags: u32,
            count: *mut u32,
            credentials: *mut *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut core::ffi::c_void);
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 4096 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        Some(String::from_utf16_lossy(slice))
    }

    let mut count: u32 = 0;
    let mut creds_ptr: *mut *mut CredentialW = std::ptr::null_mut();
    let ok = unsafe { CredEnumerateW(std::ptr::null(), 0, &mut count, &mut creds_ptr) };
    if ok == 0 || creds_ptr.is_null() || count == 0 {
        return 0;
    }

    let mut targets_to_delete: Vec<(Vec<u16>, u32)> = Vec::new();
    unsafe {
        let items = std::slice::from_raw_parts(creds_ptr, count as usize);
        for &cred_ptr in items {
            if cred_ptr.is_null() {
                continue;
            }
            let cred = &*cred_ptr;
            if cred.cred_type != 1 {
                continue;
            }
            if let Some(t_str) = wide_ptr_to_string(cred.target_name) {
                let lower = t_str.trim().to_ascii_lowercase();
                let is_claude_oauth = !lower.contains("fdtools")
                    && !lower.contains("claude-guard")
                    && !lower.contains("claudeguard")
                    && (lower.starts_with("claude code")
                        || lower.starts_with("claude-code")
                        || lower.starts_with("claude.ai")
                        || lower.starts_with("anthropic"));
                if is_claude_oauth {
                    let mut wide: Vec<u16> = t_str.encode_utf16().collect();
                    wide.push(0);
                    targets_to_delete.push((wide, cred.cred_type));
                }
            }
        }
        CredFree(creds_ptr as *mut core::ffi::c_void);
    }

    let mut deleted = 0usize;
    for (wide_name, ctype) in targets_to_delete {
        let del_ok = unsafe { CredDeleteW(wide_name.as_ptr(), ctype, 0) };
        if del_ok != 0 {
            deleted += 1;
        }
    }
    deleted
}

#[cfg(not(windows))]
fn purge_claude_win32_generic_credentials() -> usize {
    0
}

/// BUG-07：目录清理后置缓存与封号闩锁失效（与 `lib` 共享同一原语，确保仅清桌面端时绝不误删 CLI 封号组织）
pub(crate) fn post_cleanup_invalidate_audit_cache(
    cache_path: &Path, touches_desktop_auth: bool, touches_cli_auth: bool, remaining_cli_org: Option<&str>,
) {
    if touches_desktop_auth || touches_cli_auth {
        crate::account_audit::invalidate_audit_cache_after_cleanup(
            cache_path, "default", touches_desktop_auth, touches_cli_auth, remaining_cli_org,
        );
    }
}

/// 拍板 4：支持无痕模式（`skip_backup=true` 时跳过凭据明文 ZIP 备份，直接按勾选项彻底清洗）
pub fn backup_and_clean_claude_dirs_selected_with_options(
    selected_categories: Option<&[String]>,
    skip_backup: bool,
) -> Result<BackupInfo, String> {
    let started = std::time::Instant::now();
    // BAN-02：若当前以管理员权限运行，先静默停止 CoworkVMService 释放关联数据句柄
    let _ = crate::process::stop_cowork_vm_service_if_elevated();
    // 循环强杀并等待直至 Claude 进程树归 0（最长 3 秒），防止 Electron/MSIX 句柄未释放导致 Cookies/logs 删除失败
    for attempt in 0..10 {
        let _ = kill_claude_process_tree(false);
        if crate::process::list_claude_processes().is_empty() {
            break;
        }
        if attempt < 9 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    }
    let remaining_procs = crate::process::list_claude_processes();
    if !remaining_procs.is_empty() {
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 仍有 {} 个 Claude 进程无法终止（可能以更高权限运行），为防止备份残缺与句柄锁冲突已中止清理，请先手动关闭 Claude 后重试。",
            remaining_procs.len()
        ));
    }
    // 额外等待 200ms 确保 Windows 文件系统句柄彻底释放
    std::thread::sleep(std::time::Duration::from_millis(200));
    let roots = discover_claude_data_roots();
    let info = backup_and_clean_with_roots_selected_with_options(
        &backups_dir(),
        &roots,
        selected_categories,
        skip_backup,
    )?;
    // ACC-P0-1 + P1-12 + P2-3：仅当勾选清理登录态或日志时才删除 statusline-quota.json 并失效云端缓存（仅清 cache/telemetry 时不误删当前额度快照）
    // BAN-02 + Zone-B P1-1 修复：严禁因仅勾选 `"logs"` 调用 invalidate_profile_cloud_cache 解锁封号锁存（否则用户取消勾选 auth 只删日志即可洗白回 76 分）！
    let touches_desktop_auth = selected_categories
        .map(|cats| cats.iter().any(|c| c == "auth"))
        .unwrap_or(true);
    let touches_cli_auth = selected_categories
        .map(|cats| cats.iter().any(|c| c == "cli_auth_and_backups"))
        .unwrap_or(true);
    if touches_desktop_auth || touches_cli_auth {
        let cred_purged = purge_claude_win32_generic_credentials();
        if cred_purged > 0 {
            crate::logger::log_info(
                "maintenance",
                format!("已同步清除 Windows 凭据管理器中 {cred_purged} 条 Claude OAuth 凭据"),
            );
        }
        if let Some(local_dir) = dirs::data_local_dir() {
            crate::cmd_obs::swallow_io("maintenance", "backup_and_clean_claude_dirs_selected_with_options", "FDClaudeGuard", fs::remove_file(local_dir.join("FDClaudeGuard").join("statusline-quota.json")));
        }
        // BUG-07：统一委托给单一原语，仅清桌面端时透传剩余 CLI org，严禁先全量清空导致 CLI 封号闩锁丢失
        let remaining_cli_org = if touches_desktop_auth && !touches_cli_auth {
            crate::account_audit::peek_local_cli_org_prefix8()
        } else {
            None
        };
        post_cleanup_invalidate_audit_cache(
            &crate::account_audit::default_audit_cache_path(),
            touches_desktop_auth,
            touches_cli_auth,
            remaining_cli_org.as_deref(),
        );
    }
    crate::logger::log_event(
        "INFO",
        "maintenance",
        "backup_and_clean_done",
        Some(started.elapsed().as_millis() as u64),
        format!(
            "清理全部完成 (skip_backup={skip_backup}): {} ({})，耗时 {}ms",
            info.file_name,
            info.size_label,
            started.elapsed().as_millis()
        ),
        None,
    );
    Ok(info)
}

/// 向后兼容入口：按默认安全分类集合执行备份清理
pub fn backup_and_clean_claude_dirs() -> Result<BackupInfo, String> {
    backup_and_clean_claude_dirs_selected(None)
}

pub fn backup_and_clean_with_roots(bdir: &Path, roots: &ClaudeDataRoots) -> Result<BackupInfo, String> {
    backup_and_clean_with_roots_selected(bdir, roots, None)
}

pub fn backup_and_clean_with_roots_selected(
    bdir: &Path,
    roots: &ClaudeDataRoots,
    selected_categories: Option<&[String]>,
) -> Result<BackupInfo, String> {
    backup_and_clean_with_roots_selected_with_options(bdir, roots, selected_categories, false)
}

pub fn backup_and_clean_with_roots_selected_with_options(
    bdir: &Path,
    roots: &ClaudeDataRoots,
    selected_categories: Option<&[String]>,
    skip_backup: bool,
) -> Result<BackupInfo, String> {
    let selected_set: std::collections::HashSet<String> = match selected_categories {
        Some(list) if !list.is_empty() => list.iter().cloned().collect(),
        Some(_) => {
            return Err(crate::cmd_obs::errm("maintenance", "backup_and_clean_with_roots_selected_with_options", format!("[{FD_ERR_BACKUP_TX}] 请至少勾选 1 个清理项目再执行。")));
        }
        None => DEFAULT_CLEAN_CATEGORIES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    let (info, archived_paths) = if skip_backup {
        (
            BackupInfo {
                file_name: "无痕清理（未保留凭据明文 ZIP 备份）".into(),
                full_path: String::new(),
                created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                created_ts: chrono::Utc::now().timestamp(),
                size_bytes: 0,
                size_label: "0 B".into(),
                kind: "clean_traceless".into(),
            },
            std::collections::HashSet::new(),
        )
    } else {
        create_snapshot_zip_for_categories_inner(bdir, "clean", roots, Some(&selected_set))?
    };

    let (entries, _) = scan_all_claude_roots(roots);
    let mut removed_files = 0usize;
    let mut freed_bytes = 0u64;
    let mut locked_auth_failures: Vec<String> = Vec::new();
    for e in entries {
        if let FileDisposition::Category(cid, will_backup) = e.disposition {
            if selected_set.contains(cid) {
                let is_critical_auth = cid == CLEAN_CAT_AUTH || cid == CLEAN_CAT_CLI_AUTH;
                // BUG-P1-18 + ACC-P0-1：非无痕模式下要求备份的文件仅当确实已归档进 ZIP 才允许删除；
                // 若是核心鉴权/指纹文件被占用导致未能归档或未能删除，必须登记报错，绝不静默跳过报成功！
                if !skip_backup && will_backup && !archived_paths.contains(&e.abs_path) {
                    if is_critical_auth {
                        locked_auth_failures.push(format!("{} (被进程占用无法归档)", e.display_hint));
                    }
                    continue;
                }
                if cid == CLEAN_CAT_CLI_AUTH && e.zip_name == "cli/.claude.json" {
                    if let Err(err) = crate::config::ensure_no_reparse_point_in_path(&e.abs_path, "清理 .claude.json 前置安全校验失败") {
                        locked_auth_failures.push(format!("{} ({err})", e.display_hint));
                    } else {
                        let clear_projects = selected_set.contains(CLEAN_CAT_ACCOUNT_SESSIONS);
                        match strip_oauth_account_from_claude_json_ext(&e.abs_path, clear_projects) {
                            Ok(_) => removed_files += 1,
                            Err(err) => locked_auth_failures.push(format!("{} ({err})", e.display_hint)),
                        }
                    }
                } else {
                    if let Err(err) = crate::config::ensure_no_reparse_point_in_path(&e.abs_path, "清理目标路径重解析点拦截") {
                        if is_critical_auth {
                            locked_auth_failures.push(format!("{} ({err})", e.display_hint));
                        }
                        continue;
                    }
                    match fs::remove_file(&e.abs_path) {
                        Ok(()) => {
                            removed_files += 1;
                            freed_bytes = freed_bytes.saturating_add(e.size_bytes);
                        }
                        Err(err) => {
                            if is_critical_auth && e.abs_path.exists() {
                                locked_auth_failures.push(format!("{} ({err})", e.display_hint));
                            }
                        }
                    }
                }
            }
        }
    }

    // 清理变空的子目录（受保护目录与未勾选目录因为内部仍有文件不会被删除）
    for target in [
        roots.classic_roaming.as_deref(),
        roots.classic_local.as_deref(),
        roots.telemetry.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        prune_empty_subdirs(target);
    }
    for m in &roots.msix_roots {
        prune_empty_subdirs(&m.roaming);
        prune_empty_subdirs(&m.local);
    }
    for extra in &roots.msix_claude_data {
        if extra.package_dir_name != "__root_files__" {
            prune_empty_subdirs(&extra.dir);
        }
    }
    if let Some(dot_claude) = roots
        .cli_credentials
        .as_deref()
        .and_then(|p| p.parent())
        .or_else(|| roots.cli_backups_dir.as_deref().and_then(|p| p.parent()))
    {
        for cli_sub in [
            "projects",
            "todos",
            "plans",
            "shell-snapshots",
            "ide",
            "debug",
            "cache",
            "statsig",
            "session-env",
        ] {
            prune_empty_subdirs(&dot_claude.join(cli_sub));
        }
    }

    if !locked_auth_failures.is_empty() {
        let preview: Vec<&str> = locked_auth_failures.iter().take(4).map(String::as_str).collect();
        let more = if locked_auth_failures.len() > 4 {
            format!(" 等共 {} 项", locked_auth_failures.len())
        } else {
            String::new()
        };
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 检测到关键鉴权/指纹文件被系统或残留进程占用，未能彻底洗净：{}{more}。请彻底关闭 Claude/终端后重试，严禁带残留换号连坐！",
            preview.join("；")
        ));
    }

    crate::logger::log_info(
        "maintenance",
        format!(
            "分项清理完成: selected={:?} skip_backup={skip_backup} removed_files={removed_files} freed={}",
            selected_set.iter().collect::<Vec<_>>(),
            format_size(freed_bytes)
        ),
    );
    Ok(info)
}

/// ACC-P0-1：白名单清洗 `~/.claude.json`——仅保留纯本地 UI/工作区偏好键，彻底抹除 `oauthAccount`、`machineID`、`userID`、`anonymousId`、`firstStartTime` 及全部 `cached*`/`*Cache` 旧号设备与风控指纹，杜绝同机换号连坐！
pub fn strip_oauth_account_from_claude_json(path: &Path) -> Result<bool, String> {
    strip_oauth_account_from_claude_json_ext(path, false)
}

pub fn strip_oauth_account_from_claude_json_ext(
    path: &Path,
    clear_projects: bool,
) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path).map_err(|e| crate::cmd_obs::errm("maintenance", "strip_oauth_account_from_claude_json_ext", format!("读取 .claude.json 失败: {e}")))?;
    let mut val: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|e| crate::cmd_obs::errm("maintenance", "strip_oauth_account_from_claude_json_ext", format!("解析 .claude.json 失败: {e}")))?;
    let Some(obj) = val.as_object_mut() else {
        return Ok(false);
    };
    const SAFE_LOCAL_PREF_WHITELIST: &[&str] = &[
        "theme",
        "projects",
        "mcpServers",
        "autoUpdaterStatus",
        "preferredNotifChannel",
        "shiftEnterKeyBindingInstalled",
        "editorMode",
        "verbose",
        "hasCompletedOnboarding",
        "installMethod",
        "tipsHistory",
    ];
    let before_len = obj.len();
    obj.retain(|k, _| {
        if clear_projects && k == "projects" {
            return false;
        }
        SAFE_LOCAL_PREF_WHITELIST.contains(&k.as_str())
    });
    // P2-3：若未勾选清空全部 projects，仍剥离 projects.* 子对象中的 lastSessionId 等旧号会话标识
    let mut stripped_project_session = false;
    if !clear_projects {
        if let Some(projects_map) = obj.get_mut("projects").and_then(|v| v.as_object_mut()) {
            for proj in projects_map.values_mut() {
                if let Some(pobj) = proj.as_object_mut() {
                    if pobj.remove("lastSessionId").is_some() {
                        stripped_project_session = true;
                    }
                }
            }
        }
    }
    if obj.len() == before_len && !stripped_project_session {
        return Ok(false);
    }
    let out =
        serde_json::to_string_pretty(&val).map_err(|e| crate::cmd_obs::errm("maintenance", "strip_oauth_account_from_claude_json_ext", format!("序列化 .claude.json 失败: {e}")))?;
    crate::config::atomic_write_text_safe(path, &out, "写回 .claude.json 失败")?;
    Ok(true)
}

/// 供账户审计页「清理 CLI 凭据与备份」按钮一键调用：先原子 ZIP 备份，再清理 CLI 登录态与旧备份
pub fn clean_claude_cli_credentials_with_backup_in(
    bdir: &Path,
    home_dir: Option<&Path>,
) -> Result<BackupInfo, String> {
    clean_claude_cli_credentials_with_backup_with_dirs(
        bdir,
        home_dir,
        home_dir.map(|h| h.join(".claude")).as_deref(),
    )
}

fn clean_claude_cli_credentials_with_backup_with_dirs(
    bdir: &Path,
    home_dir: Option<&Path>,
    cli_dir: Option<&Path>,
) -> Result<BackupInfo, String> {
    // 优先清理自定义 CLAUDE_CONFIG_DIR 下的 .claude.json，否则回退 home/.claude.json；同步纳入 telemetry 防止离线队列补传旧号遥测
    let custom_claude_json = cli_dir
        .map(|d| d.join(".claude.json"))
        .filter(|p| p.exists());
    let roots = ClaudeDataRoots {
        telemetry: cli_dir.map(|d| d.join("telemetry")),
        cli_claude_json: custom_claude_json.or_else(|| home_dir.map(|h| h.join(".claude.json"))),
        cli_credentials: cli_dir.map(|d| d.join(".credentials.json")),
        cli_backups_dir: cli_dir.map(|d| d.join("backups")),
        ..Default::default()
    };
    let cats = vec![
        CLEAN_CAT_CLI_AUTH.to_string(),
        CLEAN_CAT_TELEMETRY.to_string(),
    ];
    backup_and_clean_with_roots_selected(bdir, &roots, Some(&cats))
}

/// 供账户审计页直接调用的默认路径 CLI 备份清理（兼容 CLAUDE_CONFIG_DIR，强制循环强杀至 0 进程否则中止 + 清理旧 statusline-quota.json、Win32 OAuth 凭据与云端缓存）
pub fn clean_claude_cli_credentials_with_backup() -> Result<BackupInfo, String> {
    if !list_claude_processes().is_empty() {
        for _ in 0..10 {
            let _ = crate::process::kill_claude_process_tree(true);
            std::thread::sleep(std::time::Duration::from_millis(200));
            if list_claude_processes().is_empty() {
                break;
            }
        }
        let leftover = list_claude_processes();
        if !leftover.is_empty() {
            return Err(format!(
                "[{FD_ERR_BACKUP_TX}] 检测到 {} 个 Claude 进程仍未退出，已中止 CLI 清理以防文件占用损坏，请先彻底关闭 Claude 后重试。",
                leftover.len()
            ));
        }
    }
    let cli_dir = crate::config::resolve_claude_cli_dir();
    let info = clean_claude_cli_credentials_with_backup_with_dirs(
        &backups_dir(),
        dirs::home_dir().as_deref(),
        cli_dir.as_deref(),
    )?;
    let _ = purge_claude_win32_generic_credentials();
    crate::cmd_obs::swallow_io("maintenance", "clean_claude_cli_credentials_with_backup", "remove_file", fs::remove_file(
        crate::account_audit::statusline_bridge::default_statusline_quota_path(),
    ));
    crate::account_audit::invalidate_profile_cloud_cache_preserve_ban_latch(
        &crate::account_audit::default_audit_cache_path(),
        "default",
    );
    Ok(info)
}

/// 手动创建一份当前环境快照（含 MSIX 与 Local\Claude-Data，自动跳过大缓存与 VM 镜像，不清理目录）
pub fn create_manual_backup_snapshot() -> Result<BackupInfo, String> {
    let roots = discover_claude_data_roots();
    create_snapshot_zip_with_roots(&backups_dir(), "manual", &roots)
}

/// 严格校验 ZIP 条目相对路径，彻底阻断 `..`、绝对路径、UNC 前缀、反斜杠与 Windows 盘符穿越（Zip Slip）
pub(crate) fn is_safe_zip_entry_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
    {
        return false;
    }
    let trimmed = name.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let mut has_component = false;
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        has_component = true;
    }
    if !has_component {
        return false;
    }
    Path::new(trimmed)
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// ZIP 安全打包与解压同源硬预算（对齐 `MAX_SCAN_ENTRIES_PER_ROOT` 并覆盖重度 CLI 用户数 GB 会话归档，同时防外部高压缩比 ZIP Bomb 造成磁盘爆满或 OOM）
const MAX_ZIP_ENTRIES: usize = 100_000;
const MAX_ZIP_SINGLE_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const ZIP_BUDGET_SAFETY_HEADROOM_BYTES: u64 = 32 * 1024 * 1024;

/// 校验 ZIP 完整性并计算总解压体积（流式分块校验 + 条目/单文件/总量硬预算，防 ZIP Bomb 与大快照 OOM）
pub fn verify_zip_integrity(zip_path: &Path) -> Result<(usize, u64), String> {
    let file = File::open(zip_path)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "verify_zip_integrity", format!("[{FD_ERR_BACKUP_TX}] 打开备份 ZIP 失败: {e}")))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "verify_zip_integrity", format!("[{FD_ERR_BACKUP_TX}] 备份 ZIP 格式损坏: {e}")))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 备份 ZIP 条目数超过安全上限 ({} > {MAX_ZIP_ENTRIES})，已拒绝校验",
            archive.len()
        ));
    }
    let mut total_uncompressed = 0u64;
    let mut file_count = 0usize;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| crate::cmd_obs::errm("maintenance", "verify_zip_integrity", format!("[{FD_ERR_BACKUP_TX}] 校验 ZIP 条目失败: {e}")))?;
        let name = entry.name().to_string();
        if !is_safe_zip_entry_name(&name) {
            return Err(crate::cmd_obs::errm("maintenance", "verify_zip_integrity", format!("[{FD_ERR_BACKUP_TX}] 检测到非法路径穿越条目: {name}")));
        }
        if !entry.is_dir() {
            let remaining_total = MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(total_uncompressed);
            let single_cap = MAX_ZIP_SINGLE_FILE_BYTES.min(remaining_total);
            let mut limited = (&mut entry).take(single_cap.saturating_add(1));
            let copied = std::io::copy(&mut limited, &mut std::io::sink())
                .map_err(|e| crate::cmd_obs::errm("maintenance", "verify_zip_integrity", format!("[{FD_ERR_BACKUP_TX}] ZIP 条目 CRC/解压校验失败 ({name}): {e}")))?;
            if copied > MAX_ZIP_SINGLE_FILE_BYTES {
                return Err(format!(
                    "[{FD_ERR_BACKUP_TX}] ZIP 单文件解压体积超过安全上限 ({name} > {} 字节)，已拦截",
                    MAX_ZIP_SINGLE_FILE_BYTES
                ));
            }
            total_uncompressed = total_uncompressed.saturating_add(copied);
            if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES {
                return Err(format!(
                    "[{FD_ERR_BACKUP_TX}] ZIP 总解压体积超过安全上限 ({MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES} 字节)，已拦截潜在 ZIP Bomb"
                ));
            }
            file_count += 1;
        }
    }

    Ok((file_count, total_uncompressed))
}

#[cfg(windows)]
fn check_free_disk_space(target_dir: &Path, required_bytes: u64) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // 严格提取绝对本地盘符 A..=Z（跳过 UNC 网络路径与相对路径，杜绝拼接非法 PowerShell 表达式）
    let canonical_or_abs = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    let raw_s = canonical_or_abs.to_string_lossy();
    let trimmed = raw_s.strip_prefix(r"\\?\").unwrap_or(&raw_s);
    let mut chars = trimmed.chars();
    let first = chars.next();
    let second = chars.next();
    let Some(drive) = first
        .filter(|c| c.is_ascii_alphabetic() && second == Some(':'))
        .map(|c| c.to_ascii_uppercase())
    else {
        return Ok(());
    };
    let out = crate::config::system_command("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; (Get-PSDrive -Name {drive} -ErrorAction SilentlyContinue).Free"
            ),
        ])
        .output();
    if let Ok(o) = out {
        if let Ok(free) = crate::startup_audit::decode_windows_cmd_output(&o.stdout)
            .trim()
            .parse::<u64>()
        {
            if free < required_bytes {
                return Err(format!(
                    "[{FD_ERR_BACKUP_TX}] 目标磁盘 {drive}: 剩余空间不足（需要至少 2 倍余量 {}，当前可用 {}）",
                    format_size(required_bytes),
                    format_size(free)
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_free_disk_space(_target_dir: &Path, _required_bytes: u64) -> Result<(), String> {
    Ok(())
}

/// BAN-02：检查备份 ZIP 是否被打标为封号污染快照（防止用户误点一键还原将已封禁设备/Cookie 指纹重新写回本机触发连坐）
pub fn is_backup_zip_contaminated(zip_path: &Path) -> bool {
    if zip_path
        .file_name()
        .map(|n| n.to_string_lossy().contains("-contaminated-"))
        .unwrap_or(false)
    {
        return true;
    }
    let Ok(file) = File::open(zip_path) else {
        return false;
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return false;
    };
    let Ok(manifest_entry) = archive.by_name("backup-manifest.json") else {
        return false;
    };
    let mut raw = String::new();
    if manifest_entry.take(64 * 1024).read_to_string(&mut raw).is_err() {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("contaminated").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

/// 原子事务还原：校验 0 进程 + 污染快照拦截 + ZIP 完整性 + 2 倍磁盘余量 → 自动建 pre-restore 安全点 → 临时目录解压 → 原子重命名切换
pub fn restore_backup_file(file_name: &str) -> Result<String, String> {
    validate_safe_backup_zip_name(file_name)?;

    let procs = list_claude_processes();
    if !procs.is_empty() {
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 检测到 {} 个 Claude 进程运行中，原子还原前必须确保 Claude 为 0 进程。",
            procs.len()
        ));
    }

    let bdir = backups_dir();
    let zip_path = bdir.join(file_name);
    crate::config::ensure_no_reparse_point_in_path(&zip_path, "原子还原备份安全校验")?;
    if !zip_path.exists() {
        return Err(crate::cmd_obs::errm("maintenance", "restore_backup_file", format!("[{FD_ERR_BACKUP_TX}] 找不到备份文件: {file_name}")));
    }
    if is_backup_zip_contaminated(&zip_path) {
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 已拦截高危还原：备份快照 {file_name} 创建于封号污染环境（contaminated），直接一键还原会将已封禁账号的 Cookie 与设备指纹写回本机导致新号连坐！如确需提取其中个别个人文件，请在备份文件夹手动解压。"
        ));
    }

    let (_, uncompressed_bytes) = verify_zip_integrity(&zip_path)?;
    check_free_disk_space(&bdir, uncompressed_bytes.saturating_mul(2).saturating_add(16 * 1024 * 1024))?;

    let roots = discover_claude_data_roots();

    // 还原前强制先创建「还原前安全点 (pre-restore)」，随时支持反悔回滚（覆盖经典 + MSIX）
    let safety_point = create_snapshot_zip_with_roots(&bdir, "pre-restore", &roots)?;

    let restored = atomic_extract_and_swap_with_roots(
        &zip_path,
        &roots,
        dirs::data_local_dir().as_deref(),
    )?;

    Ok(format!(
        "已自动建立还原前安全点 {}，并原子还原 {restored} 个文件自 {file_name}。",
        safety_point.file_name
    ))
}

/// 先解压到临时目录并校验，全部成功后再安全合并写回目标目录（向后兼容旧签名）
pub fn atomic_extract_and_swap(
    zip_path: &Path,
    roaming: Option<&Path>,
    local: Option<&Path>,
    telemetry: Option<&Path>,
) -> Result<usize, String> {
    let roots = ClaudeDataRoots {
        classic_roaming: roaming.map(Path::to_path_buf),
        classic_local: local.map(Path::to_path_buf),
        telemetry: telemetry.map(Path::to_path_buf),
        ..Default::default()
    };
    atomic_extract_and_swap_with_roots(zip_path, &roots, None)
}

/// 原子解压并按文件粒度合并写回经典目录 + MSIX LocalCache + Local\Claude-Data（绝不覆盖受保护的 vm_bundles、程序本体与未备份的 MCP 配置）
pub fn atomic_extract_and_swap_with_roots(
    zip_path: &Path,
    roots: &ClaudeDataRoots,
    data_local_dir_for_msix: Option<&Path>,
) -> Result<usize, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = RESTORE_STAGING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let staging_parent = zip_path.parent().unwrap_or_else(|| Path::new("."));
    let staging_root = staging_parent.join(format!(
        ".restore-staging-{}-{}-{seq}",
        std::process::id(),
        nanos
    ));
    crate::config::ensure_no_reparse_point_in_path(
        &staging_root,
        &format!("[{FD_ERR_BACKUP_TX}] 校验临时还原目录路径失败"),
    )?;
    // 独占创建（若已存在同名目录或预置 Junction 直接报错拒绝）
    fs::create_dir(&staging_root)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 独占创建临时还原目录失败: {e}")))?;
    let _staging_guard = TempDirGuard(staging_root.clone());

    let file = File::open(zip_path)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 打开备份 ZIP 失败: {e}")))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 解析备份 ZIP 失败: {e}")))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!(
            "[{FD_ERR_BACKUP_TX}] 备份 ZIP 条目数超过安全上限 ({} > {MAX_ZIP_ENTRIES})，已拒绝还原",
            archive.len()
        ));
    }

    let mut extracted = 0usize;
    let mut extracted_total_bytes = 0u64;
    let mut has_roaming = false;
    let mut has_local = false;
    let mut has_telemetry = false;
    let mut has_cli = false;
    let mut has_claude_data_root = false;
    let mut msix_buckets: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    let mut claude_data_buckets: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 读取 ZIP 条目失败: {e}")))?;
        let name = entry.name().to_string();
        if entry.is_dir()
            || name == "backup-manifest.txt"
            || name == "backup-manifest.json"
            || !is_safe_zip_entry_name(&name)
        {
            continue;
        }
        let target_dest: Option<PathBuf> = if let Some(rel) = name.strip_prefix("roaming/") {
            has_roaming = true;
            Some(staging_root.join("roaming").join(rel))
        } else if let Some(rel) = name.strip_prefix("local/") {
            has_local = true;
            Some(staging_root.join("local").join(rel))
        } else if let Some(rel) = name.strip_prefix("telemetry/") {
            has_telemetry = true;
            Some(staging_root.join("telemetry").join(rel))
        } else if let Some(rel) = name.strip_prefix("cli/") {
            has_cli = true;
            Some(staging_root.join("cli").join(rel))
        } else if let Some(rest) = name.strip_prefix("msix/") {
            // msix/<package_dir_name>/(roaming|local)/<rel>
            let mut parts = rest.splitn(3, '/');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(pkg), Some(kind @ ("roaming" | "local")), Some(rel))
                    if is_allowed_claude_package_dir_name(pkg) && !rel.is_empty() =>
                {
                    msix_buckets.insert((pkg.to_string(), kind.to_string()));
                    Some(staging_root.join("msix").join(pkg).join(kind).join(rel))
                }
                _ => None,
            }
        } else if let Some(rel) = name.strip_prefix("claude-data-root/") {
            if !rel.is_empty() {
                has_claude_data_root = true;
                Some(staging_root.join("claude-data-root").join(rel))
            } else {
                None
            }
        } else if let Some(rest) = name.strip_prefix("claude-data/") {
            // claude-data/<package_dir_name>/<rel>（对 `<pkg_dir>__<State>` 同样校验拆分后的 `pkg_dir` 属于 Claude/Anthropic 白名单且无 `..` 穿越）
            let mut parts = rest.splitn(2, '/');
            match (parts.next(), parts.next()) {
                (Some(pkg), Some(rel)) if !rel.is_empty() => {
                    let pkg_valid = if let Some((pkg_dir, sub_state)) = pkg.rsplit_once("__") {
                        if matches!(
                            sub_state,
                            "LocalState"
                                | "RoamingState"
                                | "TempState"
                                | "AC_INetCookies"
                                | "AC_INetCache"
                        ) {
                            is_allowed_claude_package_dir_name(pkg_dir)
                        } else {
                            is_allowed_claude_package_dir_name(pkg)
                        }
                    } else {
                        is_allowed_claude_package_dir_name(pkg)
                    };
                    if pkg_valid {
                        claude_data_buckets.insert(pkg.to_string());
                        Some(staging_root.join("claude-data").join(pkg).join(rel))
                    } else {
                        None
                    }
                }
                _ => None,
            }
        } else {
            None
        };

        if let Some(dest) = target_dest {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 创建临时子目录失败: {e}")))?;
            }
            let mut out_f = File::create(&dest)
                .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 创建临时还原文件失败: {e}")))?;
            let remaining_total = MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(extracted_total_bytes);
            let single_cap = MAX_ZIP_SINGLE_FILE_BYTES.min(remaining_total);
            let mut limited = (&mut entry).take(single_cap.saturating_add(1));
            let copied = std::io::copy(&mut limited, &mut out_f)
                .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 流式解压文件失败: {e}")))?;
            if copied > MAX_ZIP_SINGLE_FILE_BYTES {
                return Err(format!(
                    "[{FD_ERR_BACKUP_TX}] 单文件解压超限 ({name} > {MAX_ZIP_SINGLE_FILE_BYTES} 字节)，已中止还原"
                ));
            }
            extracted_total_bytes = extracted_total_bytes.saturating_add(copied);
            if extracted_total_bytes > MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES {
                return Err(format!(
                    "[{FD_ERR_BACKUP_TX}] 总解压体积超限 ({MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES} 字节)，已中止还原"
                ));
            }
            extracted += 1;
        }
    }

    // BUG-P0-14：还原写回目标目录前先清理受控目录内的过期 WAL/LDB/旧日志脏文件（绝不碰受保护目录与软链），再安全写回并拦目标软链穿越
    let merge_into_dest = |src: PathBuf, dest: &Path, is_classic_local: bool| -> Result<(), String> {
        if !src.exists() {
            return Ok(());
        }
        purge_restorable_stale_files(&src, dest, is_classic_local)?;
        copy_dir_recursive(&src, dest)
    };

    let mut res = Ok(());
    if has_roaming {
        if let Some(dest) = roots.classic_roaming.as_deref() {
            res = res.and_then(|_| merge_into_dest(staging_root.join("roaming"), dest, false));
        }
    }
    if has_local {
        if let Some(dest) = roots.classic_local.as_deref() {
            res = res.and_then(|_| merge_into_dest(staging_root.join("local"), dest, true));
        }
    }
    if has_telemetry {
        if let Some(dest) = roots.telemetry.as_deref() {
            res = res.and_then(|_| merge_into_dest(staging_root.join("telemetry"), dest, false));
        }
    }
    if has_cli {
        let cli_stage = staging_root.join("cli");
        if let Some(dest) = roots.cli_claude_json.as_deref() {
            let src = cli_stage.join(".claude.json");
            if src.exists() {
                res = res.and_then(|_| {
                    ensure_not_symlink_target(dest)?;
                    fs::copy(&src, dest)
                        .map(|_| ())
                        .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 还原 .claude.json 失败: {e}")))
                });
            }
        }
        if let Some(dest) = roots.cli_credentials.as_deref() {
            let src = cli_stage.join(".claude").join(".credentials.json");
            if src.exists() {
                res = res.and_then(|_| {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 创建 .claude 目录失败: {e}")))?;
                    }
                    ensure_not_symlink_target(dest)?;
                    fs::copy(&src, dest)
                        .map(|_| ())
                        .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 还原 .credentials.json 失败: {e}")))
                });
            }
        }
        if let Some(dest) = roots.cli_backups_dir.as_deref() {
            let src = cli_stage.join(".claude").join("backups");
            if src.exists() {
                res = res.and_then(|_| merge_into_dest(src, dest, false));
            }
        }
        // R2-P1-8：同步还原 $HOME/.claude.json.backup* 与 ~/.claude/{debug,cache,statsig,session-env}
        if let Some(home_dir) = roots.cli_claude_json.as_deref().and_then(|p| p.parent()) {
            if let Ok(rd) = fs::read_dir(&cli_stage) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if fname.starts_with(".claude.json.backup") && ent.path().is_file() {
                        let dst = home_dir.join(&fname);
                        let src = ent.path();
                        res = res.and_then(|_| {
                            ensure_not_symlink_target(&dst)?;
                            fs::copy(&src, &dst)
                                .map(|_| ())
                                .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 还原 {fname} 失败: {e}")))
                        });
                    }
                }
            }
        }
        if let Some(dot_claude) = roots.cli_credentials.as_deref().and_then(|p| p.parent()) {
            for sub in [
                "debug",
                "cache",
                "statsig",
                "session-env",
                "projects",
                "todos",
                "plans",
                "shell-snapshots",
                "ide",
            ] {
                let src = cli_stage.join(".claude").join(sub);
                if src.exists() {
                    let dst = dot_claude.join(sub);
                    res = res.and_then(|_| merge_into_dest(src, &dst, false));
                }
            }
            let hist_src = cli_stage.join(".claude").join("history.jsonl");
            if hist_src.exists() {
                let hist_dst = dot_claude.join("history.jsonl");
                res = res.and_then(|_| {
                    ensure_not_symlink_target(&hist_dst)?;
                    fs::copy(&hist_src, &hist_dst)
                        .map(|_| ())
                        .map_err(|e| crate::cmd_obs::errm("maintenance", "atomic_extract_and_swap_with_roots", format!("[{FD_ERR_BACKUP_TX}] 还原 history.jsonl 失败: {e}")))
                });
            }
        }
    }
    if has_claude_data_root {
        let target_root = roots
            .msix_claude_data
            .iter()
            .find(|m| m.package_dir_name == "__root_files__")
            .map(|m| m.dir.clone())
            .or_else(|| data_local_dir_for_msix.map(|base| base.join("Claude-Data")));
        if let Some(dest) = target_root {
            let src = staging_root.join("claude-data-root");
            res = res.and_then(|_| copy_dir_recursive(&src, &dest));
        }
    }
    for (pkg, kind) in msix_buckets {
        if !is_allowed_claude_package_dir_name(&pkg) {
            continue;
        }
        let target_dest = roots
            .msix_roots
            .iter()
            .find(|m| m.package_dir_name == pkg)
            .map(|m| if kind == "roaming" { m.roaming.clone() } else { m.local.clone() })
            .or_else(|| {
                data_local_dir_for_msix.map(|base| {
                    base.join("Packages")
                        .join(&pkg)
                        .join("LocalCache")
                        .join(if kind == "roaming" { "Roaming" } else { "Local" })
                        .join("Claude")
                })
            });
        if let Some(dest) = target_dest {
            let src = staging_root.join("msix").join(&pkg).join(&kind);
            res = res.and_then(|_| merge_into_dest(src, &dest, false));
        }
    }
    for pkg in claude_data_buckets {
        let target_dest = roots
            .msix_claude_data
            .iter()
            .find(|m| m.package_dir_name == pkg)
            .map(|m| m.dir.clone())
            .or_else(|| {
                data_local_dir_for_msix.and_then(|base| {
                    // R2-P1-8 + BAN-02：兼容 MSIX LocalState / RoamingState / TempState / AC\INetCookies / AC\INetCache，二次校验 pkg_dir 合法性与包名白名单
                    if let Some((pkg_dir, sub_state)) = pkg.rsplit_once("__") {
                        if matches!(sub_state, "LocalState" | "RoamingState" | "TempState") {
                            return is_allowed_claude_package_dir_name(pkg_dir)
                                .then(|| base.join("Packages").join(pkg_dir).join(sub_state));
                        }
                        if sub_state == "AC_INetCookies" {
                            return is_allowed_claude_package_dir_name(pkg_dir).then(|| {
                                base.join("Packages")
                                    .join(pkg_dir)
                                    .join("AC")
                                    .join("INetCookies")
                            });
                        }
                        if sub_state == "AC_INetCache" {
                            return is_allowed_claude_package_dir_name(pkg_dir).then(|| {
                                base.join("Packages")
                                    .join(pkg_dir)
                                    .join("AC")
                                    .join("INetCache")
                            });
                        }
                    }
                    is_allowed_claude_package_dir_name(&pkg)
                        .then(|| base.join("Claude-Data").join(&pkg))
                })
            });
        if let Some(dest) = target_dest {
            let src = staging_root.join("claude-data").join(&pkg);
            res = res.and_then(|_| merge_into_dest(src, &dest, false));
        }
    }

    res?;
    Ok(extracted)
}

/// 校验目标路径及全部私有祖先目录均非符号链接 / NTFS Junction，杜绝还原写回时软链穿越覆盖外部系统文件
fn ensure_not_symlink_target(path: &Path) -> Result<(), String> {
    crate::config::ensure_no_reparse_point_in_path(
        path,
        &format!("[{FD_ERR_BACKUP_TX}] 还原目标重解析点校验失败"),
    )
}

/// 清理将被本次还原覆盖的同级目录内的新增脏文件（如 SQLite `-wal`/`-shm`、LevelDB `.ldb` 与旧日志），
/// 严格跳过所有受保护目录（`vm_bundles`、程序本体、用户 MCP/会话目录）及任何软链，避免混合残留损坏数据库。
fn purge_restorable_stale_files(src: &Path, dst: &Path, is_classic_local: bool) -> Result<(), String> {
    ensure_not_symlink_target(dst)?;
    if !dst.is_dir() {
        return Ok(());
    }
    let Ok(src_entries) = fs::read_dir(src) else {
        return Ok(());
    };
    for ent in src_entries.flatten() {
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        let lower = name_str.to_ascii_lowercase();
        if is_protected_dir_name(&lower, is_classic_local).is_some()
            || is_personal_mcp_or_skill_dir(&lower)
        {
            continue;
        }
        let sp = ent.path();
        let dp = dst.join(&name);
        if sp.is_dir() {
            if dp.exists() {
                ensure_not_symlink_target(&dp)?;
                if dp.is_dir() {
                    // 若目标子目录为易损数据库/日志目录（Network/Local Storage/Session Storage/IndexedDB/logs/leveldb），清空其中的过期残片
                    let is_db_or_log_dir = matches!(
                        lower.as_str(),
                        "network"
                            | "local storage"
                            | "session storage"
                            | "indexeddb"
                            | "leveldb"
                            | "logs"
                            | "databases"
                    );
                    if is_db_or_log_dir {
                        if let Ok(rd) = fs::read_dir(&dp) {
                            for child in rd.flatten() {
                                let cp = child.path();
                                if let Ok(cm) = fs::symlink_metadata(&cp) {
                                    if crate::config::is_reparse_or_symlink_meta(&cm) {
                                        continue;
                                    }
                                    if cm.is_dir() {
                                        crate::cmd_obs::swallow("maintenance", "purge_restorable_stale_files", "remove_dir_contents_safe", crate::config::remove_dir_contents_safe(&cp));
                                        crate::cmd_obs::swallow_io("maintenance", "purge_restorable_stale_files", "remove_dir", fs::remove_dir(&cp));
                                    } else {
                                        crate::cmd_obs::swallow_io("maintenance", "purge_restorable_stale_files", "remove_file", fs::remove_file(&cp));
                                    }
                                }
                            }
                        }
                    } else {
                        purge_restorable_stale_files(&sp, &dp, is_classic_local)?;
                    }
                }
            }
        } else {
            // 若是 SQLite 主文件（如 Cookies / Preferences），同步清除同级可能残留的 -wal / -shm / -journal 伴生文件
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = dst.join(format!("{name_str}{suffix}"));
                if let Ok(sm) = fs::symlink_metadata(&sidecar) {
                    if !sm.file_type().is_symlink() && sm.is_file() {
                        crate::cmd_obs::swallow_io("maintenance", "purge_restorable_stale_files", "remove_file", fs::remove_file(&sidecar));
                    }
                }
            }
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    ensure_not_symlink_target(dst)?;
    fs::create_dir_all(dst).map_err(|e| crate::cmd_obs::errm("maintenance", "copy_dir_recursive", format!("[{FD_ERR_BACKUP_TX}] 创建还原目标目录失败: {e}")))?;
    for entry in fs::read_dir(src)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "copy_dir_recursive", format!("[{FD_ERR_BACKUP_TX}] 读取临时目录失败: {e}")))?
        .flatten()
    {
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        ensure_not_symlink_target(&dp)?;
        if sp.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else {
            fs::copy(&sp, &dp)
                .map_err(|e| crate::cmd_obs::errm("maintenance", "copy_dir_recursive", format!("[{FD_ERR_BACKUP_TX}] 拷贝还原文件失败: {e}")))?;
        }
    }
    Ok(())
}

/// 零侵入采集脱敏后的 Claude 官方诊断元数据（system-info / vm-info / mcp-info / supported-features / settings.json）
fn collect_official_diag_metadata() -> Vec<(String, String)> {
    let mut collected = Vec::new();
    let diag_names = [
        "system-info.txt",
        "vm-info.json",
        "mcp-info.json",
        "supported-features-info.json",
    ];

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    let roots = discover_claude_data_roots();
    if let Some(local) = roots.classic_local {
        search_dirs.push(local.clone());
        search_dirs.push(local.join("logs"));
    }
    if let Some(roaming) = roots.classic_roaming {
        search_dirs.push(roaming.clone());
        search_dirs.push(roaming.join("logs"));
    }
    for m in roots.msix_roots {
        search_dirs.push(m.roaming.clone());
        search_dirs.push(m.roaming.join("logs"));
        search_dirs.push(m.local.clone());
        search_dirs.push(m.local.join("logs"));
    }

    for name in diag_names {
        for dir in &search_dirs {
            let p = dir.join(name);
            if p.is_file() {
                if let Ok(raw) = fs::read_to_string(&p) {
                    collected.push((format!("official-diag/{name}"), sanitize_for_telemetry(&raw)));
                    break;
                }
            }
        }
    }

    // 仅以最小白名单提取 CLI settings.json 的排障所需字段（统一复用 resolve_claude_cli_dir）
    if let Some(settings) = crate::config::resolve_claude_cli_dir().map(|d| d.join("settings.json")) {
        if let Ok(raw) = fs::read_to_string(settings) {
            let safe_summary = extract_whitelisted_claude_settings_diag(&raw);
            collected.push((
                "official-diag/claude-settings.json".into(),
                sanitize_for_telemetry(&safe_summary),
            ));
        }
    }

    collected
}

/// 白名单提取 `~/.claude/settings.json` 中的排障摘要字段（绝不导出未知 env 键、hooks 脚本与第三方密钥）
fn extract_whitelisted_claude_settings_diag(raw: &str) -> String {
    const SAFE_ENV_KEYS: &[&str] = &[
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_TELEMETRY",
        "DISABLE_ERROR_REPORTING",
        "DISABLE_BUG_COMMAND",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_URL",
    ];
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
    else {
        return serde_json::json!({ "parseError": true }).to_string();
    };
    let mut env_out = serde_json::Map::new();
    let mut other_env_count = 0usize;
    if let Some(env_obj) = val.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if SAFE_ENV_KEYS.contains(&k.as_str()) {
                env_out.insert(k.clone(), v.clone());
            } else {
                other_env_count += 1;
            }
        }
    }
    let has_statusline = val.get("statusLine").is_some();
    let statusline_bridge_active = val
        .get("statusLine")
        .and_then(|v| serde_json::to_string(v).ok())
        .map(|s| s.contains("--statusline-bridge") || s.contains("fd-quota-bridge"))
        .unwrap_or(false);
    serde_json::to_string_pretty(&serde_json::json!({
        "whitelistedEnv": env_out,
        "omittedOtherEnvKeyCount": other_env_count,
        "hasStatusLine": has_statusline,
        "statusLineBridgeActive": statusline_bridge_active,
        "hasHooks": val.get("hooks").is_some(),
        "hasMcpServers": val.get("mcpServers").is_some(),
    }))
    .unwrap_or_else(|_| "{}".into())
}

/// 导出脱敏 AI 排障包（严格包含 manifest.json 魔数 0x12708F87、官方状态与诊断元数据、运行日志，统一占位符 <REDACTED:2W>）
pub fn export_ai_diagnostic_bundle(
    context_item_id: Option<&str>,
    cfg: &AppConfig,
    snapshot: &GuardSnapshot,
    report: &PreflightReport,
    logs: &[LogEvent],
) -> Result<DiagnosticBundleResult, String> {
    let focus_item = context_item_id.and_then(|id| report.items.iter().find(|i| i.id == id));

    let mut md = String::new();
    md.push_str("# FD Claude Guard 脱敏排障上下文\n\n");
    md.push_str(&format!(
        "- 生成时间：{}\n- 协议魔数：{}\n- 当前状态：{}（必须项 {}/{}，建议项 {}/{}）\n- 当前锁定节点：{}（地区 {}）| 脱敏出口：{}\n- Clash Verge：{}（端口 {}，在线：{}）\n- Anthropic 官方服务状态：{}（{}）\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        DIAG_MANIFEST_MAGIC_HEX,
        snapshot.status_label,
        snapshot.must_passed,
        snapshot.must_total,
        snapshot.opt_passed,
        snapshot.opt_total,
        snapshot.current_node,
        snapshot.region_code,
        snapshot.exit_ip_masked,
        snapshot.clash_version,
        snapshot.clash_port,
        snapshot.clash_online,
        snapshot.anthropic_status_indicator,
        snapshot.anthropic_status_desc
    ));

    if let Some(it) = focus_item {
        md.push_str(&format!(
            "\n## 聚焦排查项：{}\n- 状态：{:?}\n- 摘要：{}\n- 探针证据：\n```text\n{}\n```\n",
            it.title, it.status, it.summary, it.evidence
        ));
    }

    md.push_str("\n## 全部两级三防线实测摘要\n");
    for it in &report.items {
        md.push_str(&format!("- [{:?}] {}：{}\n", it.status, it.title, it.summary));
    }

    md.push_str("\n## 账号观测与噪音摘要（含 MSIX 与轮转日志）\n");
    let acct_audit = crate::watchdog::audit_claude_logs_for_accounts();
    let (_, log_stats_live) = crate::watchdog::collect_log_analysis(&[]);
    let ban_attribution = crate::watchdog::build_ban_attribution_snapshot(
        logs,
        &acct_audit,
        log_stats_live.timezone_jump_warning.as_deref(),
        &snapshot.region_code,
        snapshot.node_drift_warn,
        snapshot.kill_switch_active,
    );
    md.push_str(&format!(
        "- 已扫描日志数（含 main1.log 轮转与 MSIX）：{}\n- 观测到的 orgId 前缀（{}）：{}\n- 观测到的 accountId 前缀（{}）：{}\n- 关联过验证受限/高危 403 的 orgId：{}\n- 已自动排除的无关噪音条数：{}\n- 72h 封号前置高危因子：{}\n",
        acct_audit.scanned_files,
        acct_audit.unique_org_ids.len(),
        if acct_audit.unique_org_ids.is_empty() { "无".into() } else { acct_audit.unique_org_ids.join(", ") },
        acct_audit.unique_account_ids.len(),
        if acct_audit.unique_account_ids.is_empty() { "无".into() } else { acct_audit.unique_account_ids.join(", ") },
        if acct_audit.restricted_org_ids.is_empty() { "无".into() } else { acct_audit.restricted_org_ids.join(", ") },
        log_stats_live.ignored_noise_count,
        if ban_attribution.top_risk_factors.is_empty() {
            "无".into()
        } else {
            ban_attribution.top_risk_factors.join(", ")
        }
    ));
    if let Some(ref tz_warn) = log_stats_live.timezone_jump_warning {
        md.push_str(&format!("- 历史时区跳变提醒：{tz_warn}\n"));
    }

    md.push_str("\n## 最近异常与行为日志（最多 12 条）\n");
    if logs.is_empty() {
        md.push_str("- （暂无 Claude 客户端日志记录）\n");
    } else {
        for ev in logs.iter().take(12) {
            md.push_str(&format!(
                "- [{}] {} ({})：{}\n  上下文：{}\n",
                ev.tag, ev.title, ev.file, ev.cause, ev.context
            ));
        }
    }

    let guard_runtime_logs = crate::logger::read_recent_logs(80);
    let recent_7d_jsonl = crate::logger::collect_recent_jsonl_files(7);
    md.push_str("\n## FD Claude Guard 结构化运行日志（今日最近 30 条 JSONL）\n```jsonl\n");
    if guard_runtime_logs.is_empty() {
        md.push_str("（当前尚无落盘运行日志）\n");
    } else {
        let start = guard_runtime_logs.len().saturating_sub(30);
        for line in &guard_runtime_logs[start..] {
            md.push_str(line);
            md.push('\n');
        }
    }
    md.push_str("```\n");

    let official_diag = collect_official_diag_metadata();
    let review_template = build_ai_review_prompt_template(
        snapshot,
        report,
        recent_7d_jsonl.len(),
        official_diag.len(),
    );
    let sanitized_review = sanitize_for_telemetry(&review_template);
    let sanitized_md = sanitize_for_telemetry(&md);
    let ban_attr_json = sanitize_for_telemetry(
        &serde_json::to_string_pretty(&ban_attribution).unwrap_or_else(|_| "{}".into()),
    );
    let raw_json = serde_json::to_string_pretty(&serde_json::json!({
        "schemaVersion": 2,
        "config": cfg,
        "snapshot": snapshot,
        "preflight": report,
        "banAttribution72h": ban_attribution,
        "recentLogs": logs.iter().take(20).collect::<Vec<_>>(),
        "guardRuntimeLogs": guard_runtime_logs,
        "packagedJsonlFiles": recent_7d_jsonl.iter().map(|(n, _)| n).collect::<Vec<_>>(),
        "officialDiagFiles": official_diag.iter().map(|(k, _)| k).collect::<Vec<_>>(),
    }))
    .unwrap_or_else(|_| "{}".into());
    let sanitized_json = sanitize_for_telemetry(&raw_json);

    let manifest_json = serde_json::to_string_pretty(&serde_json::json!({
        "magic": DIAG_MANIFEST_MAGIC,
        "magicHex": DIAG_MANIFEST_MAGIC_HEX,
        "schemaVersion": 2,
        "product": "FD Claude Guard",
        "version": env!("CARGO_PKG_VERSION"),
        "redactPlaceholder": REDACT_PLACEHOLDER,
        "createdAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "officialMetadataCount": official_diag.len(),
        "runtimeJsonlFileCount": recent_7d_jsonl.len(),
        "includesAiReviewPrompt": true,
        "includesBanAttribution": true,
    }))
    .unwrap_or_else(|_| "{}".into());

    let out_dir = dirs::desktop_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."));
    // BUG-P2-05：精确到秒且采用不可预测独占临时文件 + 原子提交，防并发碰撞与软链覆写
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let zip_name = format!("FDClaudeGuard-诊断包-{ts}.zip");
    let zip_path = out_dir.join(&zip_name);
    let (tmp_path, file) = crate::config::create_unique_temp_file_safe(
        &out_dir,
        &zip_name,
        "创建诊断包 ZIP 失败",
    )?;
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    zip.start_file("manifest.json", options)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入 manifest.json 失败: {e}")))?;
    zip.write_all(manifest_json.as_bytes())
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入 manifest.json 内容失败: {e}")))?;

    zip.start_file("ban-attribution.json", options)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入 ban-attribution.json 失败: {e}")))?;
    zip.write_all(ban_attr_json.as_bytes())
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入 ban-attribution.json 内容失败: {e}")))?;

    zip.start_file("ai-diagnostic-prompt.md", options)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入诊断 Markdown 失败: {e}")))?;
    zip.write_all(sanitized_md.as_bytes())
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入诊断 Markdown 内容失败: {e}")))?;

    zip.start_file("ai-review-prompt.md", options)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入 AI 复盘模板失败: {e}")))?;
    zip.write_all(sanitized_review.as_bytes())
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入 AI 复盘模板内容失败: {e}")))?;

    zip.start_file("sanitized-report.json", options)
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入诊断 JSON 失败: {e}")))?;
    zip.write_all(sanitized_json.as_bytes())
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("写入诊断 JSON 内容失败: {e}")))?;

    // 自动打包最近 7 天的脱敏 guard-runtime-YYYYMMDD.jsonl
    for (file_name, content) in recent_7d_jsonl {
        let entry_name = format!("logs/{file_name}");
        if zip.start_file(entry_name, options).is_ok() {
            crate::cmd_obs::swallow("maintenance", "export_ai_diagnostic_bundle", "write_all", zip.write_all(content.as_bytes()));
        }
    }

    for (zip_entry, content) in official_diag {
        if zip.start_file(zip_entry, options).is_ok() {
            crate::cmd_obs::swallow("maintenance", "export_ai_diagnostic_bundle", "write_all", zip.write_all(content.as_bytes()));
        }
    }

    zip.finish()
        .map_err(|e| crate::cmd_obs::errm("maintenance", "export_ai_diagnostic_bundle", format!("封存诊断包 ZIP 失败: {e}")))?;
    crate::config::atomic_replace_file_safe(&tmp_path, &zip_path, "原子提交诊断包 ZIP 失败")?;
    tmp_guard.disarm();

    crate::logger::log_event(
        "INFO",
        "maintenance",
        "diag_bundle_exported",
        None,
        format!("导出脱敏 AI 排障包完成: {}", zip_path.display()),
        Some(serde_json::json!({ "magic": DIAG_MANIFEST_MAGIC_HEX })),
    );

    Ok(DiagnosticBundleResult {
        zip_path: zip_path.to_string_lossy().to_string(),
        prompt_markdown: sanitized_md,
        manifest_magic: DIAG_MANIFEST_MAGIC,
    })
}

/// 生成附带在诊断包中的持续复盘优化模板 `ai-review-prompt.md`
pub fn build_ai_review_prompt_template(
    snapshot: &GuardSnapshot,
    report: &PreflightReport,
    jsonl_file_count: usize,
    official_meta_count: usize,
) -> String {
    let failed_must: Vec<String> = report
        .items
        .iter()
        .filter(|i| i.part == crate::state::CheckPart::Must && i.status != crate::state::CheckStatus::Ok)
        .map(|i| format!("{} ({})", i.title, i.id))
        .collect();

    format!(
        r#"# FD Claude Guard 运行日志与防封复盘分析模板（ai-review-prompt.md）

请作为资深 Windows 安全工程与桌面架构师，结合本压缩包内的以下文件做系统复盘与迭代优化建议：
- `manifest.json`（协议魔数 `{}`，统一脱敏占位符 `{}`）
- `logs/guard-runtime-YYYYMMDD.jsonl`（最近 7 天共 {} 份结构化运行日志，记录探针耗时、失败归因、一键修复、熔断与休眠唤醒预阻断时间轴、落地 IP 静默漂移及前端错误）
- `sanitized-report.json`（当前 12 项必须 + 7 项建议体检全量实测快照）
- `official-diag/*`（{} 份脱敏官方诊断元数据）

## 当前基线快照
- 状态：{}（必须项 {}/{}，建议项 {}/{}）
- 锁定节点：{}（地区 {}）| 脱敏出口：{}
- Anthropic 官方状态页：{}（{}）
- 当前未通过必须项：{}

## 请重点复盘以下 5 个维度并输出可执行改进清单
1. **探针性能与可靠性**：统计 `logs/guard-runtime-*.jsonl` 中 `event="preflight_done"` 的 `durationMs` 分布与慢探针瓶颈，检查是否有管道忙重试（`pipe_retry`）或超时抖动。
2. **失败根因与修复闭环**：梳理高频未通过项、一键修复（`fix_item` / `one_click_fix_all`）的成功与失败原因，评估是否存在误报或缺少自动修复路径。
3. **节点与防封安全时间轴**：审查 `landing_ip_drift`（落地 IP 静默漂移）、`killswitch_triggered`（熔断）、`wake_preblock_window`（休眠唤醒预阻断）与 CF 403 拦截记录，识别薄弱窗口。
4. **前端异常与用户体验**：排查 `module="frontend"` 的 `window.onerror` / `unhandledrejection` 与交互卡点。
5. **下阶段优先级排序（P0 / P1 / P2）**：给出具体到模块、文件与验收断言的优化建议。
"#,
        DIAG_MANIFEST_MAGIC_HEX,
        REDACT_PLACEHOLDER,
        jsonl_file_count,
        official_meta_count,
        snapshot.status_label,
        snapshot.must_passed,
        snapshot.must_total,
        snapshot.opt_passed,
        snapshot.opt_total,
        snapshot.current_node,
        snapshot.region_code,
        snapshot.exit_ip_masked,
        snapshot.anthropic_status_indicator,
        snapshot.anthropic_status_desc,
        if failed_must.is_empty() {
            "无（全绿就绪）".to_string()
        } else {
            failed_must.join("、")
        }
    )
}

/// 校验资源管理器打开路径是否严格位于受控白名单目录内（防任意可执行程序拉起、UNC 外连与协议注入）
pub fn is_allowed_explorer_target_in(path: &Path, allowed_roots: &[PathBuf]) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || trimmed.contains("://")
    {
        return false;
    }
    let resolved = if path.exists() {
        fs::canonicalize(path).ok()
    } else {
        path.parent()
            .filter(|parent| parent.is_dir())
            .and_then(|parent| fs::canonicalize(parent).ok())
    };
    let Some(resolved) = resolved else {
        return false;
    };
    allowed_roots
        .iter()
        .filter_map(|root| fs::canonicalize(root).ok())
        .any(|root_canon| resolved == root_canon || resolved.starts_with(&root_canon))
}

fn default_allowed_explorer_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(d) = dirs::data_dir() {
        roots.push(d.join("FDClaudeGuard"));
        roots.push(d.join("Claude"));
        roots.push(d.join("io.github.clash-verge-rev.clash-verge-rev"));
    }
    if let Some(d) = dirs::data_local_dir() {
        roots.push(d.join("FDClaudeGuard"));
        roots.push(d.join("Claude"));
        roots.push(d.join("AnthropicClaude"));
        roots.push(d.join("Packages"));
    }
    if let Some(d) = dirs::desktop_dir() {
        roots.push(d);
    }
    if let Some(cli) = crate::config::resolve_claude_cli_dir() {
        roots.push(cli);
    }
    if let Some(h) = dirs::home_dir() {
        let def_cli = h.join(".claude");
        if !roots.contains(&def_cli) {
            roots.push(def_cli);
        }
    }
    roots.push(crate::logger::guard_logs_dir());
    roots.push(backups_dir());
    roots
}

/// 在系统文件资源管理器中定位文件所在文件夹（严格白名单校验 + 防逗号截断与可执行文件误拉起）
pub fn open_folder_and_select(path: &str) -> Result<(), String> {
    let trimmed = path.trim();
    let p = Path::new(trimmed);
    let allowed = default_allowed_explorer_roots();
    if !is_allowed_explorer_target_in(p, &allowed) {
        return Err(crate::cmd_obs::errm("maintenance", "open_folder_and_select", "仅允许定位本工具受控目录（备份、日志、诊断包、Claude 与 Clash 配置目录）内的路径"));
    }
    #[cfg(windows)]
    {
        if p.is_dir() {
            crate::config::system_command("explorer")
                .arg(p)
                .spawn()
                .map_err(|e| crate::cmd_obs::errm("maintenance", "open_folder_and_select", format!("打开文件夹失败: {e}")))?;
        } else if p.is_file() {
            let display = p.to_string_lossy();
            if display.contains(',') {
                if let Some(parent) = p.parent().filter(|d| d.is_dir()) {
                    crate::config::system_command("explorer")
                        .arg(parent)
                        .spawn()
                        .map_err(|e| crate::cmd_obs::errm("maintenance", "open_folder_and_select", format!("打开文件夹失败: {e}")))?;
                }
            } else {
                crate::config::system_command("explorer")
                    .arg(format!("/select,{}", p.display()))
                    .spawn()
                    .map_err(|e| crate::cmd_obs::errm("maintenance", "open_folder_and_select", format!("打开文件夹失败: {e}")))?;
            }
        } else if let Some(parent) = p.parent().filter(|d| d.is_dir()) {
            crate::config::system_command("explorer")
                .arg(parent)
                .spawn()
                .map_err(|e| crate::cmd_obs::errm("maintenance", "open_folder_and_select", format!("打开文件夹失败: {e}")))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sanitizer_uses_exact_protocol_placeholder_for_all_sensitive_fields() {
        let raw = r#"
            User: alice.dev@example.com
            Header: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123
            Key: sk-ant-api03-SECRETTOKEN1234567890
            Session: sessionKey="sk-ant-sid01-verysecretvalue999"
            PublicIP: 104.28.192.44 | IPv6: 2606:4700:4700::1111 | FakeIP: 198.18.0.14 | Local: 127.0.0.1
            Time: 22:15:09
            Path: C:\Users\alice\AppData\Local\Claude\logs\main.log
        "#;

        let clean = sanitize_sensitive_text(raw);
        assert!(!clean.contains("alice.dev@example.com"));
        assert!(!clean.contains("eyJhbGciOiJIUzI1Ni"));
        assert!(!clean.contains("SECRETTOKEN1234567890"));
        assert!(!clean.contains("verysecretvalue999"));
        assert!(!clean.contains("104.28.192.44"));
        assert!(!clean.contains("2606:4700:4700::1111"));
        assert!(!clean.contains(r"Users\alice"));

        assert!(clean.contains(REDACT_PLACEHOLDER));
        assert!(clean.contains("Bearer <REDACTED:2W>"));
        assert!(clean.contains("198.18.0.14"));
        assert!(clean.contains("127.0.0.1"));
        assert!(clean.contains("22:15:09"));
    }

    #[test]
    fn atomic_backup_verify_and_swap_roundtrip() {
        let dir = tempdir().unwrap();
        let backups = dir.path().join("backups");
        let roaming = dir.path().join("roaming_claude");
        fs::create_dir_all(&roaming).unwrap();
        fs::write(roaming.join("state.json"), r#"{"org":"clean"}"#).unwrap();

        let snap = create_snapshot_zip(&backups, "clean", Some(&roaming), None, None).unwrap();
        assert!(snap.file_name.contains("-clean-"));
        let (cnt, bytes) = verify_zip_integrity(Path::new(&snap.full_path)).unwrap();
        assert!(cnt >= 2);
        assert!(bytes > 0);

        // 模拟目录污染后原子还原
        fs::write(roaming.join("state.json"), r#"{"org":"polluted"}"#).unwrap();
        let restored = atomic_extract_and_swap(
            Path::new(&snap.full_path),
            Some(&roaming),
            None,
            None,
        )
        .unwrap();
        assert_eq!(restored, 1);
        assert_eq!(
            fs::read_to_string(roaming.join("state.json")).unwrap(),
            r#"{"org":"clean"}"#
        );
    }

    #[test]
    fn msix_backup_clean_and_atomic_restore_roundtrip() {
        let dir = tempdir().unwrap();
        let backups = dir.path().join("backups");
        let cfg_base = dir.path().join("Roaming");
        let local_base = dir.path().join("Local");
        let home_base = dir.path().join("Home");
        let pkg = "Claude_pzs8sxrjxfjjc";
        let msix_roaming = local_base
            .join("Packages")
            .join(pkg)
            .join("LocalCache")
            .join("Roaming")
            .join("Claude");
        let msix_local = local_base
            .join("Packages")
            .join(pkg)
            .join("LocalCache")
            .join("Local")
            .join("Claude");
        fs::create_dir_all(msix_roaming.join("Network")).unwrap();
        fs::create_dir_all(msix_roaming.join("logs")).unwrap();
        fs::create_dir_all(&msix_local).unwrap();

        fs::write(msix_roaming.join("Network").join("Cookies"), "cookie-bytes-v1").unwrap();
        fs::write(msix_roaming.join("logs").join("main.log"), "portal.anthropic.com/verify").unwrap();
        fs::write(msix_local.join("cache.bin"), "cache-bytes-v1").unwrap();

        let roots = discover_claude_data_roots_from(Some(&cfg_base), Some(&local_base), Some(&home_base));
        assert_eq!(roots.msix_roots.len(), 1);
        assert_eq!(roots.msix_roots[0].package_dir_name, pkg);

        // 备份并清理：MSIX Cookies / main.log / cache.bin 必须被全部清空
        let snap = backup_and_clean_with_roots(&backups, &roots).unwrap();
        assert!(!msix_roaming.join("Network").join("Cookies").exists());
        assert!(!msix_roaming.join("logs").join("main.log").exists());
        assert!(!msix_local.join("cache.bin").exists());

        // 原子还原：字节级恢复原 MSIX 目录
        let restored = atomic_extract_and_swap_with_roots(
            Path::new(&snap.full_path),
            &roots,
            Some(&local_base),
        )
        .unwrap();
        assert_eq!(restored, 3);
        assert_eq!(
            fs::read_to_string(msix_roaming.join("Network").join("Cookies")).unwrap(),
            "cookie-bytes-v1"
        );
        assert_eq!(
            fs::read_to_string(msix_roaming.join("logs").join("main.log")).unwrap(),
            "portal.anthropic.com/verify"
        );
        assert_eq!(
            fs::read_to_string(msix_local.join("cache.bin")).unwrap(),
            "cache-bytes-v1"
        );
    }

    #[test]
    fn multi_install_cleanup_preview_protection_large_vm_and_selective_clean() {
        let dir = tempdir().unwrap();
        let backups = dir.path().join("backups");
        let cfg_base = dir.path().join("Roaming");
        let local_base = dir.path().join("Local");
        let home_base = dir.path().join("Home");

        // 1. 构造经典版（含程序本体 app-0.9 + Update.exe + MCP 配置 + 大缓存 + VM 镜像 + Cookie/日志）
        let classic_roaming = cfg_base.join("Claude");
        let classic_local = local_base.join("Claude");
        fs::create_dir_all(classic_roaming.join("Network")).unwrap();
        fs::create_dir_all(classic_roaming.join("logs")).unwrap();
        fs::create_dir_all(classic_roaming.join("Cache")).unwrap();
        fs::create_dir_all(classic_roaming.join("vm_bundles")).unwrap();
        fs::create_dir_all(classic_local.join("app-0.9.1")).unwrap();
        fs::create_dir_all(home_base.join(".claude").join("telemetry")).unwrap();

        fs::write(classic_roaming.join("Network").join("Cookies"), "cookie-secret").unwrap();
        fs::write(classic_roaming.join("logs").join("main.log"), "403 permission_error").unwrap();
        fs::write(classic_roaming.join("claude_desktop_config.json"), r#"{"mcpServers":{}}"#).unwrap();
        fs::write(classic_roaming.join("Cache").join("data_1"), vec![b'C'; 2 * 1024 * 1024]).unwrap();
        fs::write(classic_roaming.join("vm_bundles").join("rootfs.img"), vec![b'V'; 12 * 1024 * 1024]).unwrap();
        fs::write(classic_local.join("Update.exe"), "squirrel-updater").unwrap();
        fs::write(classic_local.join("app-0.9.1").join("Claude.exe"), "classic-binary").unwrap();
        fs::write(home_base.join(".claude").join("telemetry").join("ev.json"), "{}").unwrap();

        // 2. 构造 MSIX Local\Claude-Data（OAuth config.json + local-agent-mode-sessions）
        let cdata = local_base.join("Claude-Data").join("anthropicpbc.claude_test123");
        fs::create_dir_all(cdata.join("local-agent-mode-sessions")).unwrap();
        fs::write(cdata.join("config.json"), r#"{"oauth":"tok"}"#).unwrap();
        fs::write(cdata.join("local-agent-mode-sessions").join("s1.json"), "session-1").unwrap();

        let roots = discover_claude_data_roots_from(Some(&cfg_base), Some(&local_base), Some(&home_base));
        assert!(roots.classic_install_detected);
        assert_eq!(roots.msix_claude_data.len(), 1);

        // 3. 预览扫描校验分项与保护项
        let preview = preview_claude_cleanup_plan_with_roots(&roots, 0);
        assert!(preview.detected_install_modes.iter().any(|m| m.contains("MSIX")));
        assert!(preview.detected_install_modes.iter().any(|m| m.contains("经典")));
        assert!(preview.protected.total_bytes >= 12 * 1024 * 1024);

        let mcp_cat = preview.categories.iter().find(|c| c.id == CLEAN_CAT_MCP_SESSIONS).unwrap();
        assert!(!mcp_cat.default_selected, "个人 MCP 配置与技能必须默认不勾选防错删");
        assert_eq!(mcp_cat.file_count, 1);

        let sess_cat = preview
            .categories
            .iter()
            .find(|c| c.id == CLEAN_CAT_ACCOUNT_SESSIONS)
            .unwrap();
        assert!(
            sess_cat.default_selected,
            "账号绑定会话历史必须独立分项并默认勾选清洗防换号连坐"
        );
        assert!(sess_cat.will_backup);
        assert_eq!(sess_cat.file_count, 1);

        let cache_cat = preview.categories.iter().find(|c| c.id == CLEAN_CAT_CACHE).unwrap();
        assert!(cache_cat.default_selected);
        assert!(!cache_cat.will_backup, "可再生缓存必须仅清理不入 ZIP");

        // 4. 按默认项清理（不勾选 mcp_sessions，但默认勾选 account_sessions），断言耗时快且 0 误删
        let started = std::time::Instant::now();
        let snap = backup_and_clean_with_roots_selected(&backups, &roots, None).unwrap();
        assert!(started.elapsed().as_secs() < 5);

        // 已勾选项（含账号绑定会话目录）被清理
        assert!(!classic_roaming.join("Network").join("Cookies").exists());
        assert!(!classic_roaming.join("logs").join("main.log").exists());
        assert!(!classic_roaming.join("Cache").join("data_1").exists());
        assert!(!cdata.join("config.json").exists());
        assert!(!cdata.join("local-agent-mode-sessions").join("s1.json").exists());
        assert!(!home_base.join(".claude").join("telemetry").join("ev.json").exists());

        // 未勾选的个人 MCP 配置、以及受保护的 VM 镜像和经典程序本体 100% 完整保留！
        assert!(classic_roaming.join("claude_desktop_config.json").exists());
        assert!(classic_roaming.join("vm_bundles").join("rootfs.img").exists());
        assert!(classic_local.join("Update.exe").exists());
        assert!(classic_local.join("app-0.9.1").join("Claude.exe").exists());

        // ZIP 体积应极小（未打包 2MB 缓存和 12MB VM 镜像）
        assert!(snap.size_bytes < 512 * 1024, "ZIP 体积异常偏大: {}", snap.size_bytes);

        // 5. 还原快照：精准还原登录态、会话记录与 Local\Claude-Data\config.json，且不破坏保留的 MCP 与 VM
        let restored = atomic_extract_and_swap_with_roots(
            Path::new(&snap.full_path),
            &roots,
            Some(&local_base),
        )
        .unwrap();
        assert_eq!(restored, 5);
        assert_eq!(fs::read_to_string(cdata.join("config.json")).unwrap(), r#"{"oauth":"tok"}"#);
        assert_eq!(
            fs::read_to_string(cdata.join("local-agent-mode-sessions").join("s1.json")).unwrap(),
            "session-1"
        );
        assert!(classic_roaming.join("claude_desktop_config.json").exists());
        assert!(classic_roaming.join("vm_bundles").join("rootfs.img").exists());
    }

    #[test]
    #[ignore = "Layer 3 真机磁盘压测：真实 Windows NTFS Junction 软链 + 300MB VM 镜像 + 50MB 缓存 + 本机真实扫描实测"]
    fn live_windows_ntfs_junction_and_300mb_stress_audit() {
        let dir = tempdir().unwrap();
        let backups = dir.path().join("backups");
        let cfg_base = dir.path().join("Roaming");
        let local_base = dir.path().join("Local");
        let home_base = dir.path().join("Home");
        let external_code_dir = dir.path().join("ExternalProjectCode");

        let roaming = cfg_base.join("Claude");
        fs::create_dir_all(roaming.join("Network")).unwrap();
        fs::create_dir_all(roaming.join("logs")).unwrap();
        fs::create_dir_all(roaming.join("Cache")).unwrap();
        fs::create_dir_all(roaming.join("vm_bundles")).unwrap();
        fs::create_dir_all(&external_code_dir).unwrap();

        // 外部敏感目录，通过真实 Windows mklink /J 挂载到 Claude 目录内部，验证绝不跟随、绝不误删
        let secret_file = external_code_dir.join("important-user-code.rs");
        fs::write(&secret_file, "fn keep_me_safe() {}").unwrap();
        #[cfg(windows)]
        {
            let junction_path = roaming.join("linked_external");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction_path.to_string_lossy(),
                    &external_code_dir.to_string_lossy(),
                ])
                .status()
                .expect("执行 mklink /J 失败");
            assert!(status.success(), "创建真实 Windows NTFS Junction 失败");
        }

        // 真实写入 300MB 虚拟机镜像 + 50MB 浏览器缓存 + 登录态 + 日志 + MCP 配置
        let vm_path = roaming.join("vm_bundles").join("rootfs.img");
        {
            let f = File::create(&vm_path).unwrap();
            f.set_len(300 * 1024 * 1024).unwrap();
        }
        let cache_path = roaming.join("Cache").join("data_big");
        {
            let f = File::create(&cache_path).unwrap();
            f.set_len(50 * 1024 * 1024).unwrap();
        }
        fs::write(roaming.join("Network").join("Cookies"), "real-cookie-token").unwrap();
        fs::write(roaming.join("logs").join("main.log"), "real-log-line").unwrap();
        fs::write(roaming.join("claude_desktop_config.json"), r#"{"mcpServers":{"demo":{}}}"#).unwrap();

        let roots = discover_claude_data_roots_from(Some(&cfg_base), Some(&local_base), Some(&home_base));

        // 1. 实测预览扫描耗时
        let preview = preview_claude_cleanup_plan_with_roots(&roots, 0);
        println!(
            "=== STRESS PREVIEW ({}ms) | modes={:?} | protected={} ({:?}) ===",
            preview.scanned_ms,
            preview.detected_install_modes,
            preview.protected.size_label,
            preview.protected.reasons
        );
        assert!(preview.scanned_ms < 1000, "预览扫描过慢: {}ms", preview.scanned_ms);
        assert!(preview.protected.total_bytes >= 300 * 1024 * 1024);

        // 2. 实测默认分项备份清理耗时与防误删断言
        let t0 = std::time::Instant::now();
        let snap = backup_and_clean_with_roots_selected(&backups, &roots, None).unwrap();
        let clean_ms = t0.elapsed().as_millis();
        println!(
            "=== STRESS CLEAN ({}ms) | zip={} ({}) ===",
            clean_ms, snap.file_name, snap.size_label
        );
        assert!(clean_ms < 2000, "300MB VM + 50MB 缓存清理耗时超标: {}ms", clean_ms);
        assert!(snap.size_bytes < 100 * 1024, "ZIP 不应包含缓存/VM/外部软链，实际: {} B", snap.size_bytes);

        // 强断言：外部 Junction 目录、300MB VM 镜像、MCP 配置 100% 完好；缓存/Cookie/日志全部清空
        assert!(secret_file.exists(), "NTFS Junction 外部文件遭到误删！");
        assert_eq!(fs::read_to_string(&secret_file).unwrap(), "fn keep_me_safe() {}");
        assert!(vm_path.exists() && fs::metadata(&vm_path).unwrap().len() == 300 * 1024 * 1024);
        assert!(roaming.join("claude_desktop_config.json").exists());
        assert!(!cache_path.exists());
        assert!(!roaming.join("Network").join("Cookies").exists());
        assert!(!roaming.join("logs").join("main.log").exists());

        // 3. 顺带实测本机真实目录预扫描（纯只读）
        let real_preview = preview_claude_cleanup_plan();
        println!(
            "=== REAL MACHINE PREVIEW ({}ms) | modes={:?} | procs={} ===",
            real_preview.scanned_ms, real_preview.detected_install_modes, real_preview.active_claude_procs
        );
        for c in &real_preview.categories {
            println!(
                "  - [{}] {} | default={} backup={} | files={} size={}",
                c.id, c.title, c.default_selected, c.will_backup, c.file_count, c.size_label
            );
        }
        println!(
            "  - [protected] files={} size={} reasons={:?}",
            real_preview.protected.file_count,
            real_preview.protected.size_label,
            real_preview.protected.reasons
        );
    }

    #[test]
    fn zip_entry_name_guard_blocks_all_zip_slip_variants() {
        assert!(is_safe_zip_entry_name("roaming/Network/Cookies"));
        assert!(is_safe_zip_entry_name("msix/AnthropicPBC.Claude/roaming/logs/main.log"));
        assert!(is_safe_zip_entry_name("backup-manifest.json"));
        // 严格阻断路径穿越、绝对路径、UNC、反斜杠与 Windows 盘符
        assert!(!is_safe_zip_entry_name("../evil.txt"));
        assert!(!is_safe_zip_entry_name("roaming/../../evil.txt"));
        assert!(!is_safe_zip_entry_name("/etc/passwd"));
        assert!(!is_safe_zip_entry_name("roaming/C:\\Windows\\System32\\evil.dll"));
        assert!(!is_safe_zip_entry_name("C:/Windows/evil.txt"));
        assert!(!is_safe_zip_entry_name("roaming\\evil.txt"));
        assert!(!is_safe_zip_entry_name("roaming/./evil.txt"));
        assert!(!is_safe_zip_entry_name(""));

        // 实测真实 ZIP 文件校验：合法 ZIP 通过，含 Windows 盘符穿越条目的恶意 ZIP 100% 拦截
        let tmp = tempfile::tempdir().expect("创建临时目录失败");
        let good_zip = tmp.path().join("good.zip");
        {
            let f = File::create(&good_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("roaming/logs/main.log", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"ok log").unwrap();
            zw.finish().unwrap();
        }
        let (cnt, bytes) = verify_zip_integrity(&good_zip).expect("合法备份 ZIP 应校验通过");
        assert_eq!(cnt, 1);
        assert_eq!(bytes, 6);

        let evil_zip = tmp.path().join("evil.zip");
        {
            let f = File::create(&evil_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file(
                "roaming/C:\\Windows\\System32\\evil.txt",
                SimpleFileOptions::default(),
            )
            .unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        let err = verify_zip_integrity(&evil_zip).unwrap_err();
        assert!(err.contains("非法路径穿越"), "实得错误: {err}");
    }

    #[test]
    fn sanitize_sensitive_text_preserves_masked_email_and_redacts_plain_email() {
        let sample = "account=demo***88@example.com raw=alice.smith@example.com";
        let sanitized = sanitize_sensitive_text(sample);
        assert!(sanitized.contains("demo***88@example.com"), "已含 *** 的脱敏邮箱应原样保留，实得: {sanitized}");
        assert!(!sanitized.contains("alice.smith@example.com"), "明文邮箱必须被打码，实得: {sanitized}");
        assert!(sanitized.contains(REDACT_PLACEHOLDER));
        // P3：ya29. 与 1// 结尾为 `-` 或 `.` 时也必须完整脱敏，不得遗留尾字符
        let oauth = "a=ya29.a0AfH6SMC_1234567890-abcdef- b=ya29.a0AfH6SMC_1234567890-abcdef. c=1//0gAbCdEfGhIjKlMnOpQrStUvWxYz1234-";
        assert_eq!(sanitize_sensitive_text(oauth), format!("a={REDACT_PLACEHOLDER} b={REDACT_PLACEHOLDER} c={REDACT_PLACEHOLDER}"));
    }

    #[test]
    fn sanitize_redacts_camel_tokens_api_keys_and_proxy_userinfo() {
        let sample = r#"{"accessToken":"eyAbc123456789","refreshToken":"rt_secret_999","idToken":"id_tok_xyz"} ANTHROPIC_API_KEY=secret_key_val123 proxy=http://alice:superpass@127.0.0.1:7897 socks5://bob:pw123@10.0.0.2:1080"#;
        let out = sanitize_sensitive_text(sample);
        for leaked in [
            "eyAbc123456789",
            "rt_secret_999",
            "id_tok_xyz",
            "secret_key_val123",
            "alice:superpass",
            "bob:pw123",
        ] {
            assert!(!out.contains(leaked), "敏感字段 {leaked} 必须脱敏，实得: {out}");
        }
        assert!(out.contains("127.0.0.1:7897"), "脱敏账密后应保留本机代理端口便于排障: {out}");
    }

    #[test]
    fn atomic_restore_purges_stale_wal_and_preserves_protected_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let bdir = tmp.path().join("backups");
        let roaming = tmp.path().join("roaming");
        fs::create_dir_all(roaming.join("Network")).unwrap();
        fs::create_dir_all(roaming.join("vm_bundles")).unwrap();
        fs::write(roaming.join("Network").join("Cookies"), b"v1-cookies").unwrap();
        fs::write(roaming.join("vm_bundles").join("vm.vhdx"), b"keep-vm").unwrap();

        let roots = ClaudeDataRoots {
            classic_roaming: Some(roaming.clone()),
            ..Default::default()
        };
        let snap = create_snapshot_zip_with_roots(&bdir, "manual", &roots).unwrap();

        // 备份后模拟产生脏 WAL 文件与新污染日志
        fs::write(roaming.join("Network").join("Cookies-wal"), b"dirty-wal").unwrap();
        fs::write(roaming.join("Network").join("Cookies"), b"v2-dirty").unwrap();

        atomic_extract_and_swap_with_roots(Path::new(&snap.full_path), &roots, None).unwrap();
        assert_eq!(
            fs::read(roaming.join("Network").join("Cookies")).unwrap(),
            b"v1-cookies"
        );
        assert!(
            !roaming.join("Network").join("Cookies-wal").exists(),
            "还原后必须清除过期 SQLite -wal 脏文件"
        );
        assert_eq!(
            fs::read(roaming.join("vm_bundles").join("vm.vhdx")).unwrap(),
            b"keep-vm",
            "受保护的 vm_bundles 必须 100% 完好无损"
        );
    }

    #[test]
    fn v0415_explorer_target_whitelist_blocks_unc_and_arbitrary_exe() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed_root = tmp.path().join("FDClaudeGuard");
        let outside = tmp.path().join("Outside");
        fs::create_dir_all(&allowed_root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let ok_file = allowed_root.join("backup.zip");
        fs::write(&ok_file, b"zip").unwrap();
        let bad_file = outside.join("evil.exe");
        fs::write(&bad_file, b"mz").unwrap();

        let roots = vec![allowed_root.clone()];
        assert!(is_allowed_explorer_target_in(&ok_file, &roots));
        assert!(is_allowed_explorer_target_in(&allowed_root, &roots));
        assert!(!is_allowed_explorer_target_in(&bad_file, &roots));
        assert!(!is_allowed_explorer_target_in(
            Path::new(r"\\attacker\share\payload.exe"),
            &roots
        ));
        assert!(!is_allowed_explorer_target_in(
            Path::new("https://evil.com"),
            &roots
        ));
        // 不存在子路径指向非目录父级（如 evil.exe\x）必须被拒绝
        assert!(!is_allowed_explorer_target_in(
            &bad_file.join("nonexistent"),
            &roots
        ));
    }

    #[test]
    fn v0415_sanitizer_redacts_multival_cookie_basic_space_user_and_third_party_keys() {
        let raw = r#"
            Cookie: a=1; __Secure-next-auth.session-token=SUPERSECRETTOKEN123; extra=val
            Authorization: Basic dXNlcjpwYXNzMTIzNDU2
            Path: C:\Users\John Doe\AppData\Local\Claude\logs\main.log
            URL: https://tokensecret99@proxy.example.com/sub?api_key=MYKEY123&access_token=ACC999
            Keys: ghp_1234567890abcdefghij1234567890abcd AIzaSyDummyKeyValue123456789012345 AKIAIOSFODNN7EXAMPLE
        "#;
        let out = sanitize_sensitive_text(raw);
        for forbidden in [
            "SUPERSECRETTOKEN123",
            "dXNlcjpwYXNzMTIzNDU2",
            "John Doe",
            "tokensecret99",
            "MYKEY123",
            "ACC999",
            "ghp_1234567890",
            "AIzaSyDummyKeyValue",
            "AKIAIOSFODNN7EXAMPLE",
        ] {
            assert!(!out.contains(forbidden), "敏感内容 {forbidden} 泄露: {out}");
        }
        assert!(out.contains(REDACT_PLACEHOLDER));

        // 验证 claude-settings.json 仅提取白名单字段，绝不导出用户自定义第三方密钥
        let raw_settings = r#"{
            "env": {
                "DISABLE_TELEMETRY": "1",
                "GITHUB_TOKEN": "ghp_1234567890abcdefghij1234567890abcd",
                "CUSTOM_SECRET": "do-not-export"
            },
            "hooks": { "PreToolUse": "secret.sh" }
        }"#;
        let diag = extract_whitelisted_claude_settings_diag(raw_settings);
        assert!(diag.contains("DISABLE_TELEMETRY"));
        assert!(!diag.contains("GITHUB_TOKEN"));
        assert!(!diag.contains("do-not-export"));
        assert!(!diag.contains("secret.sh"));

        // NEW-P0-01 回归：脱敏紧凑 JSON 绝不破坏语法、不跨字段吞噬脱敏邮箱、不吃掉 \"、不跨盘符吞噬第二条路径
        let compact_json = serde_json::json!({
            "url": "https://claude.ai",
            "email": "demo***88@example.com",
            "msg": "header \"Cookie: a=1; b=SECRET_COOKIE_2\" failed",
            "paths": "C:\\Users\\alice，日志 D:\\logs\\a.log",
            "spaceDir": "C:\\Users\\John Doe",
            "note": "cookie: 0 hits, status: ok"
        })
        .to_string();
        let sanitized_json = sanitize_for_telemetry(&compact_json);
        let parsed: serde_json::Value = serde_json::from_str(&sanitized_json)
            .unwrap_or_else(|e| panic!("脱敏破坏了合法 JSON({e}): {sanitized_json}"));
        assert_eq!(parsed["url"], "https://claude.ai");
        // ACC-P0-6：云端遥测强脱敏必须连同半脱敏邮箱域名一并剥离（防企业/个人邮箱域泄露），同时保持本地 sanitize_sensitive_text 可读
        assert_eq!(parsed["email"], REDACT_PLACEHOLDER);
        assert!(sanitize_sensitive_text("demo***88@example.com").contains("demo***88@example.com"));
        assert!(!sanitized_json.contains("SECRET_COOKIE_2"));
        assert!(!sanitized_json.contains("John Doe"));
        assert!(parsed["paths"].as_str().unwrap().contains("D:\\logs\\a.log"));
        assert!(parsed["note"].as_str().unwrap().contains("hits, status: ok"));

        // ACC-P0-6 回归：压缩 IPv6、WSL/Git Bash 路径、Set-Cookie 与 32 位 hex 指纹全部脱敏
        let leak_line = "ip=2408::1234:5678 ipv6_2=::ffff:1.2.3.4 path=/mnt/c/Users/bob/proj git=/c/Users/bob Set-Cookie: __cf_bm=abc123; ant-did=deadbeef00112233445566778899aabb";
        let tel_clean = sanitize_for_telemetry(leak_line);
        assert!(!tel_clean.contains("2408::1234:5678"), "压缩 IPv6 必须打码: {tel_clean}");
        assert!(!tel_clean.contains("1.2.3.4"), "IPv4 映射 IPv6 必须打码: {tel_clean}");
        assert!(!tel_clean.contains("bob"), "WSL/Git Bash 用户名必须打码: {tel_clean}");
        assert!(!tel_clean.contains("abc123"), "Set-Cookie 值必须打码: {tel_clean}");
        assert!(!tel_clean.contains("deadbeef00112233445566778899aabb"), "32 位 hex 指纹必须打码: {tel_clean}");
        // 本机回环与时间戳不得误杀
        let safe_line = "2026-12-06 12:34:56 local=::1";
        assert_eq!(sanitize_sensitive_text(safe_line), safe_line);
    }

    #[test]
    fn v0418_redteam_claude_json_whitelist_50mb_auth_exemption_and_traceless_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let cj = tmp.path().join(".claude.json");
        fs::write(
            &cj,
            r#"{
              "theme": "dark",
              "projects": {"p1": {}},
              "oauthAccount": {"organizationUuid": "11112222-3333-4444-5555-666677778888"},
              "machineID": "dev-fingerprint-001",
              "userID": "user-fingerprint-002",
              "anonymousId": "anon-003",
              "firstStartTime": "2025-01-01T00:00:00Z",
              "cachedStatsigGates": {"flag": true},
              "modelAccessCache": {"opus": true}
            }"#,
        )
        .unwrap();
        assert!(strip_oauth_account_from_claude_json(&cj).unwrap());
        let cleaned: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cj).unwrap()).unwrap();
        assert_eq!(cleaned["theme"], "dark");
        assert!(cleaned.get("projects").is_some());
        for forbidden in [
            "oauthAccount",
            "machineID",
            "userID",
            "anonymousId",
            "firstStartTime",
            "cachedStatsigGates",
            "modelAccessCache",
        ] {
            assert!(
                cleaned.get(forbidden).is_none(),
                "换号清洗必须抹除设备/账号指纹键 {forbidden}"
            );
        }

        // >50MB 的 IndexedDB / Cookies 必须豁免保护阈值并归入 AUTH 清理，不得漏洗连坐
        let disp = classify_claude_file("Network/Cookies", 80 * 1024 * 1024, false, false, false);
        assert!(matches!(disp, FileDisposition::Category(CLEAN_CAT_AUTH, true)));

        // 无痕清理（skip_backup=true）直接删除目标文件且不在备份目录生成明文凭据 ZIP
        let bdir = tmp.path().join("backups");
        let roaming = tmp.path().join("roaming");
        fs::create_dir_all(roaming.join("Network")).unwrap();
        fs::write(roaming.join("Network").join("Cookies"), b"secret-cookie").unwrap();
        let roots = ClaudeDataRoots {
            classic_roaming: Some(roaming.clone()),
            ..Default::default()
        };
        let info = backup_and_clean_with_roots_selected_with_options(
            &bdir,
            &roots,
            Some(&[CLEAN_CAT_AUTH.to_string()]),
            true,
        )
        .unwrap();
        assert_eq!(info.kind, "clean_traceless");
        assert!(!roaming.join("Network").join("Cookies").exists());
        assert!(!bdir.exists(), "无痕清理不得生成凭据明文 ZIP 备份目录");
    }

    #[test]
    fn r2_p1_9_and_p2_3_ipv6_colon_prefix_masked_email_and_claude_json_session_strip() {
        // R2-P1-9：前导冒号 IPv6、句尾点、带端口 IPv6、***@corp.com、lastActiveOrg、_cfuvid 必须全部脱敏
        let sample = "peer ip:2408:8207::1234:5678. port 2408:8207::9:443 user=***@corp.com lastActiveOrg=org-uuid-12345 _cfuvid=secret-cf-cookie";
        let sanitized = sanitize_for_telemetry(sample);
        assert!(!sanitized.contains("2408:8207"), "公网 IPv6 不得逃逸: {sanitized}");
        assert!(!sanitized.contains("corp.com"), "掩码邮箱 ***@corp.com 不得逃逸: {sanitized}");
        assert!(!sanitized.contains("org-uuid-12345"), "lastActiveOrg 不得逃逸: {sanitized}");
        assert!(!sanitized.contains("secret-cf-cookie"), "_cfuvid 不得逃逸: {sanitized}");

        // P2-3：.claude.json 白名单清洗必须移出 customApiKeyResponses 并剥离 projects.*.lastSessionId
        let tmp = tempfile::tempdir().unwrap();
        let cj = tmp.path().join(".claude.json");
        fs::write(
            &cj,
            r#"{
                "theme": "dark",
                "customApiKeyResponses": {"approved": ["sk-ant-api03-secret"]},
                "projects": {
                    "C:\\work": {"allowedTools": ["Read"], "lastSessionId": "sess-old-999"}
                }
            }"#,
        )
        .unwrap();
        assert!(strip_oauth_account_from_claude_json(&cj).unwrap());
        let cleaned: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cj).unwrap()).unwrap();
        assert!(cleaned.get("customApiKeyResponses").is_none());
        assert!(cleaned["projects"]["C:\\work"].get("lastSessionId").is_none());
        assert_eq!(cleaned["theme"].as_str(), Some("dark"));
    }

    #[test]
    fn v0422_redteam_sanitize_jsonl_fidelity_ipv6_boundary_and_drive_traversal() {
        // P1-C5 (1)：带引号与空格的敏感 JSON 键值脱敏后必须保持合法 JSON 且不漏空格后半段
        let raw_json = r#"{"meta":{"lastActiveOrg":"abc12345","secret":"my secret123","cookie":"a=1; custom_session=SECRET999"}}"#;
        let clean_json = sanitize_sensitive_text(raw_json);
        let parsed: serde_json::Value =
            serde_json::from_str(&clean_json).expect("脱敏后必须保持 100% 合法 JSON 语法");
        assert!(!clean_json.contains("abc12345"));
        assert!(!clean_json.contains("secret123"));
        assert!(!clean_json.contains("SECRET999"));
        assert!(parsed["meta"]["secret"].as_str().unwrap().contains("REDACTED"));

        // P1-C5 (2)：单词尾部 hex + 冒号紧跟完整 8 段公网 IPv6（如 node:2408:...）绝不逃逸
        let raw_v6 = "node:2408:8207:1111:2222:3333:4444:5555:abcd interface:2408::1";
        let clean_v6 = sanitize_sensitive_text(raw_v6);
        assert!(!clean_v6.contains("2408:8207"), "公网 IPv6 不得明文逃逸: {clean_v6}");
        assert!(!clean_v6.contains("5555:abcd"), "公网 IPv6 尾段不得明文逃逸: {clean_v6}");
        assert!(clean_v6.contains("node:"), "前导字段名不应被吞掉: {clean_v6}");
        assert!(clean_v6.contains("interface:"), "interface 字段名不应被吞掉: {clean_v6}");

        // P1-B4：Windows 盘符穿越 `D:evil.zip` 必须被备份文件名守卫拦截
        assert!(validate_safe_backup_zip_name("D:evil.zip").is_err());
        assert!(validate_safe_backup_zip_name("C:..\\evil.zip").is_err());
        assert!(validate_safe_backup_zip_name("").is_err());
        assert!(validate_safe_backup_zip_name("ok.txt").is_err());
        assert!(validate_safe_backup_zip_name("manual-20261206-120000.zip").is_ok());
    }

    #[test]
    fn redteam_backup_restore_blocks_double_underscore_traversal_and_non_claude_uwp() {
        assert!(!is_allowed_claude_package_dir_name(".."));
        assert!(!is_allowed_claude_package_dir_name("."));
        assert!(!is_allowed_claude_package_dir_name("Microsoft.WindowsTerminal_8wekyb3d8bbwe"));
        assert!(!is_allowed_claude_package_dir_name("claude/../evil"));
        assert!(is_allowed_claude_package_dir_name("Claude_pzs8sxrjxfjjc"));
        assert!(is_allowed_claude_package_dir_name("AnthropicPBC.Claude_12345"));

        let tmp = tempdir().unwrap();
        let zip_path = tmp.path().join("evil-restore.zip");
        let fake_local = tmp.path().join("LocalAppData");
        fs::create_dir_all(fake_local.join("Packages")).unwrap();

        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            // 1. 试图通过 `..__LocalState` 二次拆分逃逸到 LocalAppData/LocalState
            zw.start_file("claude-data/..__LocalState/escape.txt", opts).unwrap();
            std::io::Write::write_all(&mut zw, b"pwn1").unwrap();
            // 2. 试图覆写非 Claude 的任意 UWP 应用目录
            zw.start_file(
                "claude-data/Microsoft.WindowsTerminal_8wekyb3d8bbwe__LocalState/settings.json",
                opts,
            )
            .unwrap();
            std::io::Write::write_all(&mut zw, b"pwn2").unwrap();
            zw.start_file(
                "msix/Microsoft.WindowsTerminal_8wekyb3d8bbwe/roaming/evil.txt",
                opts,
            )
            .unwrap();
            std::io::Write::write_all(&mut zw, b"pwn3").unwrap();
            // 3. 合法 Claude MSIX 条目应正常还原
            zw.start_file("claude-data/Claude_pzs8sxrjxfjjc__LocalState/ok.txt", opts)
                .unwrap();
            std::io::Write::write_all(&mut zw, b"safe-ok").unwrap();
            zw.finish().unwrap();
        }

        let roots = ClaudeDataRoots::default();
        let restored = atomic_extract_and_swap_with_roots(&zip_path, &roots, Some(&fake_local))
            .expect("合法条目应成功还原，恶意条目应被静默拒绝");
        assert_eq!(restored, 1, "仅允许 1 个合法 Claude 条目被解压还原");
        assert!(!fake_local.join("LocalState").join("escape.txt").exists());
        assert!(!fake_local
            .join("Packages")
            .join("Microsoft.WindowsTerminal_8wekyb3d8bbwe")
            .exists());
        assert_eq!(
            fs::read_to_string(
                fake_local
                    .join("Packages")
                    .join("Claude_pzs8sxrjxfjjc")
                    .join("LocalState")
                    .join("ok.txt")
            )
            .unwrap(),
            "safe-ok"
        );
    }

    #[test]
    fn cli_sessions_projects_and_contaminated_backup_tag_work_end_to_end() {
        let dir = tempdir().unwrap();
        let backups = dir.path().join("backups");
        let cfg_base = dir.path().join("Roaming");
        let local_base = dir.path().join("Local");
        let home_base = dir.path().join("Home");

        let roaming = cfg_base.join("Claude");
        fs::create_dir_all(roaming.join("logs")).unwrap();
        fs::write(
            roaming.join("logs").join("claude.ai-web.log"),
            r#"{"error":{"details":{"error_code":"account_banned"}}}"#,
        )
        .unwrap();

        let dot_claude = home_base.join(".claude");
        fs::create_dir_all(dot_claude.join("projects").join("proj-a")).unwrap();
        fs::create_dir_all(dot_claude.join("skills").join("my-skill")).unwrap();
        fs::write(dot_claude.join(".credentials.json"), r#"{"accessToken":"tok"}"#).unwrap();
        fs::write(dot_claude.join("history.jsonl"), r#"{"prompt":"hi"}"#).unwrap();
        fs::write(dot_claude.join("projects").join("proj-a").join("sess.jsonl"), "{}").unwrap();
        fs::write(
            home_base.join(".claude.json"),
            r#"{"theme":"dark","oauthAccount":{"organizationUuid":"deadbeef-1111"},"projects":{"C:/repo":{"lastSessionId":"s1"}}}"#,
        )
        .unwrap();

        let roots =
            discover_claude_data_roots_from(Some(&cfg_base), Some(&local_base), Some(&home_base));
        let snap = backup_and_clean_with_roots_selected(&backups, &roots, None).unwrap();

        assert_eq!(snap.kind, "clean-contaminated");
        assert!(snap.file_name.contains("-clean-contaminated-"));
        assert!(is_backup_zip_contaminated(Path::new(&snap.full_path)));
        assert!(!dot_claude.join("history.jsonl").exists());
        assert!(!dot_claude.join("projects").join("proj-a").join("sess.jsonl").exists());
        let cleaned_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home_base.join(".claude.json")).unwrap())
                .unwrap();
        assert!(cleaned_json.get("projects").is_none(), "默认勾选 account_sessions 时应同步清空 .claude.json projects");
        assert_eq!(cleaned_json["theme"], "dark");
    }

    #[test]
    fn sanitizer_covers_urlencoded_tokens_truncated_jwt_underscore_ipv6_and_rfc1918_172() {
        let raw = "url=https://sub.example.com/api%3Ftoken%3DmySecretSubToken99%26email%3Dalice.dev%40corp.io jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 host_2408:8207:1a2b:3c4d:5e6f:7788:99aa:bbcc lan=172.20.10.5 pub=172.32.10.5";
        let sanitized = sanitize_for_telemetry(raw);
        assert!(!sanitized.contains("mySecretSubToken99"), "URL 编码 token 未脱敏: {sanitized}");
        assert!(!sanitized.contains("alice.dev"), "URL 编码邮箱未脱敏: {sanitized}");
        assert!(!sanitized.contains("eyJzdWIi"), "截断 2 段式 JWT 未脱敏: {sanitized}");
        assert!(!sanitized.contains("2408:8207"), "紧邻下划线的 8 段公网 IPv6 未脱敏: {sanitized}");
        assert!(sanitized.contains("172.20.10.5"), "RFC1918 172.16/12 内网地址应保留: {sanitized}");
        assert!(!sanitized.contains("172.32.10.5"), "非内网 172.32 公网 IPv4 必须脱敏: {sanitized}");

        // Zone-C P1-6：拦截跨参数 *** 掩码吞噬、%3D 后无 \b 边界的 2 段 JWT、%40 半脱敏邮箱与句尾省略号 IPv6
        let edge_raw = "prev=a***b%26email%3Dreal_victim%40gmail.com tok=%3Fid_token%3DeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 m=demo***88%40corp.com v6=2408:8207:1a2b:3c4d:5e6f:7788:99aa:bbcc...";
        let edge_clean = sanitize_for_telemetry(edge_raw);
        assert!(!edge_clean.contains("real_victim"), "跨参数 *** 后的明文邮箱未脱敏: {edge_clean}");
        assert!(!edge_clean.contains("eyJzdWIi"), "%3D 后的 JWT 未脱敏: {edge_clean}");
        assert!(!edge_clean.contains("demo***88"), "%40 半脱敏邮箱未脱敏: {edge_clean}");
        assert!(!edge_clean.contains("2408:8207"), "句尾省略号 IPv6 未脱敏: {edge_clean}");
    }

    #[test]
    fn sanitizer_redacts_unix_and_wsl_user_paths_without_corrupting_lowercase_api_urls() {
        let raw = "api=https://api.github.com/users/alice mac=/Users/Alice/file wsl=/mnt/c/Users/Bob/.claude lin=/home/charlie/work";
        let clean = sanitize_sensitive_text(raw);
        assert!(
            clean.contains("https://api.github.com/users/alice"),
            "URL 小写 /users/alice 绝不可误脱敏: {clean}"
        );
        assert!(!clean.contains("/Users/Alice/"), "macOS /Users/Alice 必须脱敏: {clean}");
        assert!(clean.contains(&format!("/Users/{REDACT_PLACEHOLDER}/file")), "{clean}");
        assert!(!clean.contains("Bob"), "WSL /mnt/c/Users/Bob 必须脱敏: {clean}");
        assert!(!clean.contains("charlie"), "Linux /home/charlie 必须脱敏: {clean}");
    }

    #[test]
    fn p1_1_telemetry_json_sanitizer_end_to_end_contract() {
        let input = serde_json::json!({
            "password": "plain-password-1", "cookie": "sid=plain-cookie-val", "privateKey": "plain-private-key-val",
            "tokens": ["demoA", "demoB"], "passwords": [123456], "tokenCode": "demoE",
            "secret": { "value": 123456, "nested": ["demoD"], "count": 2, "ok": true },
            "tokenCount": 42, "hasToken": true, "authCode": 200, "emptyToken": "",
            "share": "vless://alice@198.51.100.12:1234?test=sample#office",
            "spacePath": "/Users/Demo Person/config", "bareSpace": "/Users/Demo Person",
            "parenSpace": "/Users/Demo Person (Work)/config", "commaSpace": "/Users/Demo Person, next",
            "safeUrl": "https://api.github.com/users/octocat", "safeUpperUrl": "https://example.com/Users/Public"
        });
        let out = sanitize_json_value_for_telemetry(input);
        let dumped = serde_json::to_string(&out).unwrap();
        for leak in [
            "plain-password-1", "plain-cookie-val", "plain-private-key-val",
            "demoA", "demoB", "demoD", "demoE", "123456",
            "alice", "198.51.100.12", "1234", "test=sample", "office", "Demo Person", "Person", "(Work)",
        ] {
            assert!(!dumped.contains(leak), "遥测 JSON 脱敏链路泄露 {leak}: {dumped}");
        }
        assert_eq!(out["tokenCount"], 42);
        assert_eq!(out["hasToken"], true);
        assert_eq!(out["authCode"], 200);
        assert_eq!(out["emptyToken"], "");
        assert_eq!(out["tokenCode"], REDACT_PLACEHOLDER);
        assert_eq!(out["passwords"], serde_json::json!([REDACT_PLACEHOLDER]));
        assert_eq!(out["secret"]["value"], REDACT_PLACEHOLDER);
        assert_eq!(out["secret"]["count"], 2);
        assert_eq!(out["secret"]["ok"], true);
        assert_eq!(out["safeUrl"], "https://api.github.com/users/octocat");
        assert_eq!(out["safeUpperUrl"], "https://example.com/Users/Public");
        assert_eq!(out["spacePath"], format!("/Users/{REDACT_PLACEHOLDER}/config"));
        assert_eq!(out["bareSpace"], format!("/Users/{REDACT_PLACEHOLDER}"));
        assert_eq!(out["parenSpace"], format!("/Users/{REDACT_PLACEHOLDER}/config"));
        assert_eq!(out["commaSpace"], format!("/Users/{REDACT_PLACEHOLDER}, next"));
    }
}

#[cfg(test)]
#[path = "s6_classify_tests.rs"]
mod s6_classify_tests;

#[cfg(test)]
#[path = "cleanup_latch_tests.rs"]
mod cleanup_latch_tests;
