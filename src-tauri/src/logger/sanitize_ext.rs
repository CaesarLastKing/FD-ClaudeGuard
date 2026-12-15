use crate::protocol::REDACT_PLACEHOLDER;
use regex::{Captures, Regex};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// 统计/布尔/元信息类安全后缀（避免误伤 `tokenCount`、`passwordLen` 等非敏感字段）
const SAFE_KEY_SUFFIXES: &[&str] = &[
    "count", "len", "length", "ms", "enabled", "ok", "has", "size", "bytes", "status", "code",
    "port", "version", "mode",
];

/// 判定为高敏凭证的键名子串（已做小写及连字符转下划线归一化）
const SENSITIVE_KEY_PARTS: &[&str] = &[
    "secret", "password", "passwd", "pwd", "token", "cookie", "authorization", "sessionkey",
    "session_key", "api_key", "apikey", "private_key", "privatekey", "cf_clearance",
    "sessiontoken", "authtoken", "subtoken", "accesstoken", "refreshtoken", "idtoken",
];

/// 判断键名是否属于统计/布尔/元信息类安全字段（避免误伤 `tokenCount`、`hasSecret`、`ok` 等）
fn is_safe_metric_or_bool_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    let camel_bool = |p: &str| {
        trimmed
            .strip_prefix(p)
            .and_then(|r| r.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase())
    };
    let norm = trimmed.to_ascii_lowercase().replace('-', "_");
    norm.starts_with("has_")
        || norm.starts_with("is_")
        || camel_bool("has")
        || camel_bool("is")
        || SAFE_KEY_SUFFIXES.iter().any(|s| norm.ends_with(s))
}

/// 判断键名归一化后是否包含任一高敏凭证子串（不做统计/布尔后缀豁免）
fn has_sensitive_key_part(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    let norm = trimmed.to_ascii_lowercase().replace('-', "_");
    SENSITIVE_KEY_PARTS.iter().any(|p| norm.contains(p))
}

/// 判断 JSON 对象键名是否属于高敏凭证字段，同时豁免统计与布尔状态类键名（仅作辅助校验/单测）
#[cfg(test)]
pub(crate) fn is_sensitive_json_key(key: &str) -> bool {
    !is_safe_metric_or_bool_key(key) && has_sensitive_key_part(key)
}

/// 递归脱敏 JSON 内部实现：支持敏感父键向子数组、嵌套对象与数字值透传 `force_redact`；
/// 仅当键名命中安全统计/布尔模式且值本身为 Number 或 Bool 时才豁免保真（防 `tokenCode: "demoE"` 逃逸）
fn sanitize_json_value_inner<F: Fn(&str) -> String + Copy>(
    v: Value,
    text_sanitizer: F,
    force_redact: bool,
) -> Value {
    match v {
        Value::String(s) => {
            if force_redact {
                if s.is_empty() {
                    Value::String(String::new())
                } else {
                    Value::String(REDACT_PLACEHOLDER.to_string())
                }
            } else {
                Value::String(text_sanitizer(&s))
            }
        }
        Value::Number(n) => {
            if force_redact {
                Value::String(REDACT_PLACEHOLDER.to_string())
            } else {
                Value::Number(n)
            }
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|x| sanitize_json_value_inner(x, text_sanitizer, force_redact))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, val)| {
                    let clean_key = text_sanitizer(&k);
                    let is_safe_scalar = is_safe_metric_or_bool_key(&k)
                        && matches!(val, Value::Number(_) | Value::Bool(_));
                    let child_force = if force_redact {
                        !is_safe_scalar
                    } else {
                        has_sensitive_key_part(&k) && !is_safe_scalar
                    };
                    let clean_val = sanitize_json_value_inner(val, text_sanitizer, child_force);
                    (clean_key, clean_val)
                })
                .collect(),
        ),
        other => other,
    }
}

/// 递归脱敏 JSON：同步脱敏对象键名，并对命中高敏键名的值（含嵌套数组/对象）强制脱敏
pub(crate) fn sanitize_json_value_with<F: Fn(&str) -> String + Copy>(
    v: Value,
    text_sanitizer: F,
) -> Value {
    sanitize_json_value_inner(v, text_sanitizer, false)
}

fn compile_custom_claude_dir_regex(custom_dir: &Path) -> Option<Regex> {
    let norm = custom_dir.to_string_lossy().trim().replace('/', "\\");
    let norm = norm.trim_end_matches('\\');
    if norm.len() < 4 || norm.eq_ignore_ascii_case(REDACT_PLACEHOLDER) {
        return None;
    }
    let parts: Vec<String> = norm.split('\\').filter(|s| !s.is_empty()).map(regex::escape).collect();
    if parts.len() < 2 {
        return None;
    }
    // swallow-ok: 已 escape 的用户自定义路径正则，失败时仅降级跳过自定义目录脱敏
    Regex::new(&format!("(?i){}", parts.join(r"(?:\\\\|\\|/)"))).ok()
}

type CustomDirReCacheEntry = Option<(PathBuf, Option<Regex>)>;

/// 脱敏代理节点分享 URI（须在邮箱/IP/Query 脱敏前调用，避免 `<REDACTED:2W>` 的 `>` 截断分享串尾部）
pub(crate) fn redact_proxy_uris(input: &str) -> String {
    static RE_PROXY_URI: OnceLock<Regex> = OnceLock::new();
    let re_proxy = RE_PROXY_URI.get_or_init(|| {
        Regex::new(r#"(?i)\b((?:ss|ssr|vmess|vless|trojan|hysteria2|hy2)://)([^\s"'<>}{\\]+)"#)
            .unwrap()
    });
    re_proxy
        .replace_all(input, |caps: &Captures| format!("{}{REDACT_PLACEHOLDER}", &caps[1]))
        .to_string()
}

/// 按需使用缓存正则脱敏自定义 `CLAUDE_CONFIG_DIR` 路径
pub(crate) fn redact_custom_claude_dir(input: &str) -> String {
    static CUSTOM_DIR_RE_CACHE: OnceLock<Mutex<CustomDirReCacheEntry>> = OnceLock::new();

    // 热路径优化：默认 ~/.claude 已由 RE_USER_PATH / RE_UNIX_USER_PATH 覆盖；
    // 仅在显式配置且通过 is_safe_claude_config_dir 安全校验时才加锁缓存自定义目录脱敏正则
    let Some(custom_dir) = std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(|v| PathBuf::from(v.to_string_lossy().trim().to_string()))
        .filter(|p| !p.as_os_str().is_empty() && crate::config::is_safe_claude_config_dir(p))
    else {
        return input.to_string();
    };
    let cache = CUSTOM_DIR_RE_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    let hit = guard.as_ref().is_some_and(|(cached, _)| *cached == custom_dir);
    if !hit {
        let compiled = compile_custom_claude_dir_regex(&custom_dir);
        *guard = Some((custom_dir, compiled));
    }
    if let Some((_, Some(re_custom))) = guard.as_ref() {
        re_custom.replace_all(input, REDACT_PLACEHOLDER).to_string()
    } else {
        input.to_string()
    }
}

/// 脱敏代理节点分享 URI，并按需使用缓存正则脱敏自定义 `CLAUDE_CONFIG_DIR` 路径（保留向后兼容入口）
#[allow(dead_code)]
pub(crate) fn redact_proxy_uris_and_custom_claude_dir(input: &str) -> String {
    let out = redact_proxy_uris(input);
    redact_custom_claude_dir(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance::sanitize_sensitive_text;
    use serde_json::json;

    #[test]
    fn sensitive_json_key_matches_secrets_and_exempts_metrics_or_booleans() {
        for k in [
            "secret", "client_secret", "password", "passwd", "pwd", "token", "cookie",
            "authorization", "sessionKey", "session_key", "api_key", "apiKey", "x-api-key",
            "private_key", "privateKey", "cf_clearance", "sessionToken", "authToken", "subToken",
            "accessToken", "refreshToken", "idToken",
        ] {
            assert!(is_sensitive_json_key(k), "应识别为高敏键: {k}");
        }
        for safe in [
            "tokenCount", "hasSecret", "has_secret", "is_token", "isTokenValid", "passwordLen",
            "secretLength", "tokenMs", "cookieEnabled", "authOk", "hasToken", "secretSize",
            "tokenBytes", "tokenStatus", "authCode", "proxyPort", "apiVersion", "secretMode",
        ] {
            assert!(!is_sensitive_json_key(safe), "不应误伤统计/布尔键: {safe}");
        }
    }

    #[test]
    fn sanitize_json_value_with_redacts_sensitive_values_and_object_keys() {
        let input = json!({
            "secret": "raw-plain-value", "password": "", "tokenCount": 42, "hasToken": true,
            "authCode": 200, "tokenCode": "demoE", "hasSecret": "raw-string-leak",
            "privateKey": "raw-priv-key",
            "tokens": ["demoA", "demoB", ""],
            "passwords": [123456],
            "nestedSecret": { "value": 123456, "items": ["demoD"], "count": 2, "ok": true },
            "alice@example.com": { "apiKey": "plain-api-key", "note": "ok" }
        });
        let out = sanitize_json_value_with(input, sanitize_sensitive_text);
        assert_eq!(out["secret"], REDACT_PLACEHOLDER);
        assert_eq!(out["password"], "");
        assert_eq!(out["tokenCount"], 42);
        assert_eq!(out["hasToken"], true);
        assert_eq!(out["authCode"], 200);
        assert_eq!(out["tokenCode"], REDACT_PLACEHOLDER);
        assert_eq!(out["hasSecret"], REDACT_PLACEHOLDER);
        assert_eq!(out["privateKey"], REDACT_PLACEHOLDER);
        assert_eq!(out["tokens"], json!([REDACT_PLACEHOLDER, REDACT_PLACEHOLDER, ""]));
        assert_eq!(out["passwords"], json!([REDACT_PLACEHOLDER]));
        assert_eq!(out["nestedSecret"]["value"], REDACT_PLACEHOLDER);
        assert_eq!(out["nestedSecret"]["items"], json!([REDACT_PLACEHOLDER]));
        assert_eq!(out["nestedSecret"]["count"], 2);
        assert_eq!(out["nestedSecret"]["ok"], true);
        assert!(out.get("alice@example.com").is_none());
        assert_eq!(out[REDACT_PLACEHOLDER]["apiKey"], REDACT_PLACEHOLDER);
        assert_eq!(out[REDACT_PLACEHOLDER]["note"], "ok");
    }

    #[test]
    fn redacts_proxy_uris_kv_passwords_unix_users_and_custom_claude_dir() {
        for uri in [
            "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#hk", "ssr://YmFzZTY0cGF5bG9hZA",
            "vmess://eyJ2IjoiMiJ9", "vless://uuid@example.com:443?security=tls",
            "trojan://pass123@example.com:443#node", "hysteria2://authpwd@example.com:443/?sni=a",
            "hy2://authpwd@example.com:443",
        ] {
            let clean = redact_proxy_uris_and_custom_claude_dir(&format!("node=\"{uri}\""));
            let prefix = &uri[..uri.find("://").unwrap() + 3];
            assert_eq!(clean, format!("node=\"{prefix}{REDACT_PLACEHOLDER}\""));
        }
        let kv = sanitize_sensitive_text(
            "password=myPass1 passwd=p2 pwd=p3 sub_token=s4 auth_token=a5 private_key=k6 /Users/alice/.claude/cfg",
        );
        for leak in ["myPass1", "p2", "p3", "s4", "a5", "k6", "alice"] {
            assert!(!kv.contains(leak), "敏感字段不应泄露 {leak}: {kv}");
        }
        struct EnvGuard(Option<std::ffi::OsString>);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => std::env::set_var("CLAUDE_CONFIG_DIR", v),
                    None => std::env::remove_var("CLAUDE_CONFIG_DIR"),
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let custom = dir.path().join("custom_claude_vault");
        std::fs::create_dir_all(&custom).unwrap();
        let _guard = EnvGuard(std::env::var_os("CLAUDE_CONFIG_DIR"));
        std::env::set_var("CLAUDE_CONFIG_DIR", &custom);
        let slash = custom.to_string_lossy().replace('\\', "/");
        let cleaned =
            redact_proxy_uris_and_custom_claude_dir(&format!("a={} b={}", custom.display(), slash));
        assert!(!cleaned.contains("custom_claude_vault") && cleaned.contains(REDACT_PLACEHOLDER));
    }
}
