use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// 脱敏后落盘的状态栏额度结构（与主程序 statusline_bridge.rs 保持 100% 契约一致）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusLineQuotaFile {
    version: u32,
    captured_at_ms: i64,
    org_prefix8: Option<String>,
    five_hour_pct: Option<f64>,
    five_hour_resets_at: Option<String>,
    seven_day_pct: Option<f64>,
    seven_day_resets_at: Option<String>,
    model_display_name: Option<String>,
}

/// 链式透传配置（保留用户原本自定义的 statusLine 命令）
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StatusLineChainConfig {
    captured_at_ms: i64,
    original_command: Option<String>,
}

fn now_epoch_ms_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn app_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("FDClaudeGuard")
}

fn epoch_to_iso(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    let dt = if raw > 100_000_000_000 {
        DateTime::<Utc>::from_timestamp_millis(raw)
    } else {
        DateTime::<Utc>::from_timestamp(raw, 0)
    }?;
    Some(dt.to_rfc3339())
}

fn normalize_resets_at(val: Option<&Value>) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        if DateTime::parse_from_rfc3339(trimmed).is_ok() {
            return Some(trimmed.to_string());
        }
        if let Ok(num) = trimmed.parse::<i64>() {
            return epoch_to_iso(num);
        }
        return None;
    }
    if let Some(n) = v.as_i64() {
        return epoch_to_iso(n);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f > 0.0 {
            return epoch_to_iso(f.round() as i64);
        }
    }
    None
}

fn extract_rate_bucket(bucket: Option<&Value>) -> (Option<f64>, Option<String>) {
    let Some(obj) = bucket.and_then(|v| v.as_object()) else {
        return (None, None);
    };
    let pct = obj
        .get("used_percentage")
        .or_else(|| obj.get("usedPercentage"))
        .or_else(|| obj.get("utilization"))
        .or_else(|| obj.get("pct"))
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 100.0));
    let resets = normalize_resets_at(obj.get("resets_at").or_else(|| obj.get("resetsAt")));
    (pct, resets)
}

fn read_current_cli_org_prefix8() -> Option<String> {
    let path = dirs::home_dir()?.join(".claude.json");
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let org = val
        .get("oauthAccount")
        .and_then(|o| o.get("organizationUuid"))
        .and_then(|v| v.as_str())?;
    let trimmed = org.trim();
    let prefix: String = trimmed.chars().take(8).collect();
    if prefix.chars().count() == 8 {
        Some(prefix.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_stdin_payload(raw: &str, now_ms: i64) -> Option<StatusLineQuotaFile> {
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let rl = val.get("rate_limits").or_else(|| val.get("rateLimits"))?;
    let (five_pct, five_resets) =
        extract_rate_bucket(rl.get("five_hour").or_else(|| rl.get("fiveHour")));
    let (seven_pct, seven_resets) =
        extract_rate_bucket(rl.get("seven_day").or_else(|| rl.get("sevenDay")));
    if five_pct.is_none() && seven_pct.is_none() {
        return None;
    }
    let model_display_name = val
        .get("model")
        .and_then(|m| m.get("display_name").or_else(|| m.get("displayName")))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(48).collect::<String>())
        .filter(|s| !s.is_empty());

    Some(StatusLineQuotaFile {
        version: 1,
        captured_at_ms: now_ms,
        org_prefix8: read_current_cli_org_prefix8(),
        five_hour_pct: five_pct,
        five_hour_resets_at: five_resets,
        seven_day_pct: seven_pct,
        seven_day_resets_at: seven_resets,
        model_display_name,
    })
}

fn atomic_write_text(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if fs::write(&tmp, text.as_bytes()).is_ok()
        && fs::rename(&tmp, path).is_err() {
            let _ = fs::write(path, text.as_bytes());
            let _ = fs::remove_file(&tmp);
        }
}

fn forward_to_original_chain(chain_path: &Path, raw_stdin: &str) -> Option<String> {
    let raw = fs::read_to_string(chain_path).ok()?;
    let cfg: StatusLineChainConfig = serde_json::from_str(&raw).ok()?;
    let orig_cmd = cfg.original_command?.trim().to_string();
    if orig_cmd.is_empty()
        || orig_cmd.contains("--statusline-bridge")
        || orig_cmd.contains("fd-quota-bridge")
    {
        return None;
    }

    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut c = Command::new("cmd.exe");
        c.args(["/C", &orig_cmd]);
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.args(["-c", &orig_cmd]);
        c
    };

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(raw_stdin.as_bytes());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child.wait_with_output().ok()?;
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout).to_string();
                    if !text.trim().is_empty() {
                        return Some(text);
                    }
                }
                return None;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

fn main() {
    let mut raw = String::new();
    let _ = io::stdin().take(256 * 1024).read_to_string(&mut raw);
    let data_dir = app_data_dir();
    let quota_path = data_dir.join("statusline-quota.json");
    let chain_path = data_dir.join("statusline-chain.json");

    if !raw.trim().is_empty() {
        if let Some(parsed) = parse_stdin_payload(&raw, now_epoch_ms_i64()) {
            if let Ok(json_text) = serde_json::to_string_pretty(&parsed) {
                atomic_write_text(&quota_path, &json_text);
            }
        }
        if let Some(forwarded) = forward_to_original_chain(&chain_path, &raw) {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(forwarded.as_bytes());
            let _ = stdout.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stdin_payload_handles_standard_and_camel_fields() {
        let raw = r#"{"rate_limits":{"five_hour":{"used_percentage":42.5,"resets_at":1796260000},"seven_day":{"used_percentage":18.0}},"model":{"display_name":"Claude Opus"}}"#;
        let parsed = parse_stdin_payload(raw, 1_796_250_000_000).expect("should parse");
        assert_eq!(parsed.five_hour_pct, Some(42.5));
        assert_eq!(parsed.seven_day_pct, Some(18.0));
        assert_eq!(parsed.model_display_name.as_deref(), Some("Claude Opus"));
    }

    #[test]
    fn utf8_multibyte_org_prefix_does_not_panic() {
        let s = "中文组织标识符测试1234";
        let prefix: String = s.trim().chars().take(8).collect();
        assert_eq!(prefix.chars().count(), 8);
    }
}
