//! Claude 桌面端与 CLI 日志单行统一分类器、时间戳解析与 MCP 隔离真源（FIX-03）
//!
//! 职责边界（全仓 `preflight`、`watchdog`、`account_audit` 三端 100% 唯一真源）：
//! 1. `parse_claude_log_timestamp`：兼容 `[2026-...Z]`、`2026-...Z: WARN`、`±HH:MM`、`±HHMM` 与无时区本地时间，
//!    统一换算为本机时区 `"%Y-%m-%d %H:%M:%S"` 与精确 `epoch_ms`，根除 UTC 日志 8 小时偏移；
//! 2. `is_mcp_log_filename`：三端统一识别并隔离第三方 MCP 插件日志，防止插件日志中的第三方 `orgId` 或 `invalid_grant` 污染主号；
//! 3. `classify_claude_log_line`：严格单行词法分类（严禁跨行拼接），排除 JSON 布尔假值（如 `"account_banned":false`）、
//!    排除成功续期（`forced_renewal succeeded`）、为 `len=130`/`len=123`/`len=164`/`len=156` 强制加非数字后边界，
//!    并将无 `revoked`/`banned`/`disabled` 同行实证的单独 `400 invalid_grant` 降级为登录会话失效提醒。

use chrono::{DateTime, FixedOffset, Local, NaiveDateTime, TimeZone};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

/// 判断日志文件名（或完整路径）是否属于第三方 MCP 插件日志（三端统一跳过封号/账号/orgId 提取）
pub fn is_mcp_log_filename(path_or_name: &str) -> bool {
    let fname = Path::new(path_or_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path_or_name);
    fname.to_ascii_lowercase().contains("mcp")
}

/// 从单行日志中提取所有 8 位小写 `orgId` 前缀（去重保序）
pub fn extract_line_org_prefixes8(line: &str) -> Vec<String> {
    static RE_ORG: OnceLock<Regex> = OnceLock::new();
    let re = RE_ORG.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:orgId|organization_uuid|organizationId|[?&]org)["'=:\s]+|/organizations/)([a-f0-9-]{8,36})"#,
        )
        .expect("valid orgId regex")
    });
    let mut out = Vec::new();
    for caps in re.captures_iter(line) {
        if let Some(m) = caps.get(1) {
            let p8: String = m.as_str().chars().take(8).collect();
            if p8.len() == 8 {
                let low = p8.to_ascii_lowercase();
                if !out.contains(&low) {
                    out.push(low);
                }
            }
        }
    }
    out
}

/// 解析时间戳 token 为 UTC 毫秒时间戳，并返回是否自带显式时区标记
fn parse_ts_token_to_utc_ms(token: &str) -> Option<(i64, bool)> {
    let trimmed = token.trim();
    if trimmed.len() < 19 {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some((dt.timestamp_millis(), true));
    }
    // 兼容空格分隔 + Z（如 `2026-12-13 08:00:00.123Z`）
    if trimmed.ends_with('Z') || trimmed.ends_with('z') {
        let normalized = format!(
            "{}T{}",
            &trimmed[..10],
            trimmed[11..].trim_end_matches(['z', 'Z'])
        );
        let rfc = format!("{normalized}Z");
        if let Ok(dt) = DateTime::parse_from_rfc3339(&rfc) {
            return Some((dt.timestamp_millis(), true));
        }
    }
    // 兼容无冒号时区偏移（如 `2026-12-13T16:00:00+0800` 或 `2026-12-13 16:00:00.123+0800`）
    for tz_fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, tz_fmt) {
            return Some((dt.timestamp_millis(), true));
        }
    }
    for naive_fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, naive_fmt) {
            let ms = Local
                .from_local_datetime(&naive)
                .earliest()
                .map(|dt| dt.timestamp_millis());
            if let Some(v) = ms {
                return Some((v, false));
            }
        }
    }
    None
}

/// 抽取日志行首的时间戳原始 token（支持前导 `[`、尾随 `]:` / `Z: WARN`、`±HH:MM` 与 `±HHMM`）
fn extract_raw_ts_token(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let s = trimmed.strip_prefix('[').unwrap_or(trimmed);
    let b = s.as_bytes();
    if b.len() < 19
        || !s.is_char_boundary(19)
        || !b[..19].iter().all(|c| c.is_ascii())
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let mut end = 19usize;
    while end < b.len() {
        let ch = b[end];
        if matches!(ch, b'Z' | b'z') {
            end += 1;
            break;
        }
        if ch.is_ascii_digit() || matches!(ch, b'.' | b'+' | b'-' | b':') {
            end += 1;
        } else {
            break;
        }
    }
    Some(s[..end].trim_end_matches([':', '-', '+', '.']))
}

/// 按指定目标时区格式化日志行时间戳（供跨时区确定性单测与本地时区共用）
pub fn parse_claude_log_timestamp_with_offset(
    line: &str,
    target_offset: FixedOffset,
) -> Option<(String, Option<i64>)> {
    let raw_token = extract_raw_ts_token(line)?;
    if let Some((ms, has_explicit_tz)) = parse_ts_token_to_utc_ms(raw_token) {
        if has_explicit_tz {
            if let Some(utc_dt) = DateTime::from_timestamp_millis(ms) {
                let disp = utc_dt
                    .with_timezone(&target_offset)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string();
                return Some((disp, Some(ms)));
            }
        }
        return Some((raw_token[..19].replace(['T', 't'], " "), Some(ms)));
    }
    Some((raw_token[..19].replace(['T', 't'], " "), None))
}

/// 抽取日志行首的原始时间戳 token（保留显式 `Z` / `±HH:MM` / `±HHMM` 后缀，剥离前导 `[` 与尾随 `]:` / `Z: WARN`）
pub fn extract_claude_log_raw_timestamp(line: &str) -> Option<String> {
    extract_raw_ts_token(line).map(ToString::to_string)
}

/// 统一解析 Claude 日志行首时间戳：返回 `(字面规范化 "YYYY-MM-DD HH:MM:SS", Option<真实 UTC epoch_ms>)`
pub fn parse_claude_log_timestamp(line: &str) -> Option<(String, Option<i64>)> {
    let raw_token = extract_raw_ts_token(line)?;
    let literal_disp = raw_token[..19].replace(['T', 't'], " ");
    if let Some((ms, _)) = parse_ts_token_to_utc_ms(raw_token) {
        return Some((literal_disp, Some(ms)));
    }
    Some((literal_disp, None))
}

/// 精确匹配 `len=<expected>` 且紧邻后一字节非 ASCII 数字（防止 `len=130` 误命中 `len=1300`）
pub fn has_exact_len_token(lower: &str, expected: u32) -> bool {
    let needle = format!("len={expected}");
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(&needle) {
        let pos = start + rel;
        let after = pos + needle.len();
        let prev_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let next_ok = after >= bytes.len() || !bytes[after].is_ascii_digit();
        if prev_ok && next_ok {
            return true;
        }
        start = after;
    }
    false
}

/// 仅在紧贴关键字前的「当前纯英文无标点短语」内检测前置英语否定词：
/// 一旦向左遇到任何字段/子句/引号/非 ASCII 分隔符（如 `,` `;` `:` `=` `"` `'` `{` `}` `[` `]` `(` `)` `|` `/` 或中文/Emoji 多字节字符），
/// 立即使用 `idx + ch.len_utf8()` 在合法 UTF-8 字符边界截断停止（零多字节切片 panic，且单引号仅在两侧均为 ASCII 字母如 `isn't` 时视作缩略撇号）。
fn is_preceded_by_english_negation(prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches([' ', '\t', '-']);
    if trimmed.is_empty() {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let clause_start = trimmed
        .char_indices()
        .rfind(|&(idx, c)| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '\t' | '-') {
                return false;
            }
            if c == '\'' {
                let prev_alpha = idx > 0 && bytes[idx - 1].is_ascii_alphabetic();
                let next_alpha = idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_alphabetic();
                return !(prev_alpha && next_alpha);
            }
            true
        })
        .map(|(idx, c)| idx + c.len_utf8())
        .unwrap_or(0);
    let local_phrase = trimmed[clause_start..].trim();
    if local_phrase.is_empty() {
        return false;
    }
    const NEG_WORDS: &[&str] = &[
        "not", "no", "non", "never", "without", "neither", "nor", "isn't", "wasn't", "aren't",
        "weren't", "hasn't", "haven't", "hadn't", "doesn't", "don't", "didn't", "won't", "can't",
        "cannot",
    ];
    const AUX_FILLERS: &[&str] = &["been", "being", "yet", "ever", "currently", "actually"];

    let mut tokens = local_phrase
        .rsplit([' ', '\t', '-'])
        .filter(|s| !s.is_empty());
    let Some(w1) = tokens.next() else {
        return false;
    };
    if NEG_WORDS.contains(&w1) {
        return true;
    }
    if AUX_FILLERS.contains(&w1) {
        if let Some(w2) = tokens.next() {
            if NEG_WORDS.contains(&w2) {
                return true;
            }
        }
    }
    false
}

/// 判断关键字在已小写化的单行日志中是否以「肯定/错误码」语义出现：
/// 1. 结构化字段（后接 `:` 或 `=`）：严格仅按其自身后置值判定（`false`/`0`/`null`/`none`/`no` 为假，其余如 `true`/`1` 直接为真，不受前置字段干扰）；
/// 2. 自然语言短语：在当前无标点子句内跳过紧邻英语否定短语（如 `not revoked`、`has not been revoked`），且同行另一处肯定证据绝不被掩盖。
pub fn has_affirmative_keyword(lower: &str, keyword: &str) -> bool {
    let bytes = lower.as_bytes();
    let kw_len = keyword.len();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(keyword) {
        let pos = start + rel;
        let after = pos + kw_len;
        let prev_boundary = pos == 0
            || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
        let next_boundary = after >= bytes.len()
            || (!bytes[after].is_ascii_alphanumeric() && bytes[after] != b'_');
        if prev_boundary && next_boundary {
            let mut tail = &lower[after..];
            tail = tail.trim_start_matches(['"', '\'', '\\', ' ', '\t']);
            if let Some(after_sep) = tail.strip_prefix([':', '=']) {
                let val = after_sep.trim_start_matches(['"', '\'', '\\', ' ', '\t']);
                let is_kv_negated = ["false", "0", "null", "none", "no"].iter().any(|neg| {
                    val.strip_prefix(neg).is_some_and(|rest| {
                        rest.is_empty()
                            || (!rest.as_bytes()[0].is_ascii_alphanumeric()
                                && rest.as_bytes()[0] != b'_')
                    })
                });
                if !is_kv_negated {
                    return true;
                }
            } else if !is_preceded_by_english_negation(&lower[..pos]) {
                return true;
            }
        }
        start = after;
    }
    false
}

/// 判定 `forced_renewal` 是否属于服务端提前吊销/强制续期失败（排除 `"forced_renewal succeeded"` 与 `revoked=false`）
pub fn is_forced_renewal_revocation_line(lower: &str) -> bool {
    if !has_affirmative_keyword(lower, "forced_renewal") {
        return false;
    }
    let has_strong_revocation = lower.contains("a live token was expired early")
        || has_affirmative_keyword(lower, "revoked")
        || has_affirmative_keyword(lower, "account_banned")
        || has_affirmative_keyword(lower, "account_suspended")
        || has_affirmative_keyword(lower, "organization_disabled");
    if has_strong_revocation {
        return true;
    }
    if lower.contains("succeeded")
        || lower.contains("renewal ok")
        || lower.contains("refreshed successfully")
    {
        return false;
    }
    has_affirmative_keyword(lower, "failed")
}

/// 判断泛化状态形容词（如 `disabled` / `banned` / `suspended`）是否在单行中明确指向账号/组织/令牌封禁或停用：
/// - 若作为结构化键值键名且值为肯定（如 `"disabled":true`、`banned=1`）→ 成立；
/// - 若作为自然语言描述：必须在同一无引号/逗号/括号子句内与主体词（`account`/`organization`/`org`/`user`/`member`/`token`/`refresh_token`/`grant`/`credential`/`session`）共现且未被英语否定词修饰；
/// - 孤立躺在无关备注/开关字段值中（如 `"note":"disabled"`、`"telemetry":"disabled"`）绝不误判为封号。
fn has_subject_scoped_status_word(lower: &str, status_word: &str) -> bool {
    const SUBJECTS: &[&str] = &[
        "account", "accounts", "organization", "organizations", "org", "user", "users", "member",
        "token", "tokens", "refresh_token", "grant", "credential", "credentials", "session",
    ];
    let bytes = lower.as_bytes();
    let kw_len = status_word.len();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(status_word) {
        let pos = start + rel;
        let after = pos + kw_len;
        let prev_boundary = pos == 0
            || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
        let next_boundary = after >= bytes.len()
            || (!bytes[after].is_ascii_alphanumeric() && bytes[after] != b'_');
        if prev_boundary && next_boundary {
            let tail = lower[after..].trim_start_matches(['"', '\'', '\\', ' ', '\t']);
            if let Some(after_sep) = tail.strip_prefix([':', '=']) {
                let val = after_sep.trim_start_matches(['"', '\'', '\\', ' ', '\t']);
                let is_kv_negated = ["false", "0", "null", "none", "no"].iter().any(|neg| {
                    val.strip_prefix(neg).is_some_and(|rest| {
                        rest.is_empty()
                            || (!rest.as_bytes()[0].is_ascii_alphanumeric()
                                && rest.as_bytes()[0] != b'_')
                    })
                });
                if !is_kv_negated {
                    return true;
                }
            } else if !is_preceded_by_english_negation(&lower[..pos]) {
                // 提取包含该词的当前局部子句（在引号、逗号、分号、冒号、等号、花/方/圆括号或非 ASCII 标点处截断）
                let is_clause_delim = |idx_in_str: usize, c: char| -> bool {
                    if c.is_ascii_alphanumeric() || matches!(c, ' ' | '\t' | '-' | '_') {
                        return false;
                    }
                    if c == '\'' {
                        let p = idx_in_str > 0 && bytes[idx_in_str - 1].is_ascii_alphabetic();
                        let n = idx_in_str + 1 < bytes.len()
                            && bytes[idx_in_str + 1].is_ascii_alphabetic();
                        return !(p && n);
                    }
                    true
                };
                let left_bound = lower[..pos]
                    .char_indices()
                    .rfind(|&(i, c)| is_clause_delim(i, c))
                    .map(|(i, c)| i + c.len_utf8())
                    .unwrap_or(0);
                let right_bound = lower[after..]
                    .char_indices()
                    .find(|&(rel_i, c)| is_clause_delim(after + rel_i, c))
                    .map(|(rel_i, _)| after + rel_i)
                    .unwrap_or(lower.len());
                let clause = &lower[left_bound..right_bound];
                let has_subject = clause
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|tok| SUBJECTS.contains(&tok));
                if has_subject {
                    return true;
                }
            }
        }
        start = after;
    }
    false
}

/// 判定 `400 invalid_grant` 是否伴随明确肯定吊销/封禁/停用词（排除 `revoked=false` / `not revoked` 及无关备注 `"note":"disabled"`，普通会话失效仅作 Warn）
pub fn is_invalid_grant_with_revocation(lower: &str) -> bool {
    let has_400_ig = lower.contains("400 invalid_grant")
        || (lower.contains("400") && has_affirmative_keyword(lower, "invalid_grant"));
    if !has_400_ig {
        return false;
    }
    has_affirmative_keyword(lower, "revoked")
        || has_affirmative_keyword(lower, "account_banned")
        || has_subject_scoped_status_word(lower, "banned")
        || has_affirmative_keyword(lower, "account_suspended")
        || has_subject_scoped_status_word(lower, "suspended")
        || has_affirmative_keyword(lower, "organization_disabled")
        || has_subject_scoped_status_word(lower, "disabled")
}

/// 判定是否为普通登录会话过期的单独 `400 invalid_grant`（不含吊销/封禁词）
pub fn is_plain_invalid_grant_session_expired(lower: &str) -> bool {
    let has_400_ig = lower.contains("400 invalid_grant")
        || (lower.contains("400") && has_affirmative_keyword(lower, "invalid_grant"));
    has_400_ig && !is_invalid_grant_with_revocation(lower)
}

/// 单行日志扫描命中的细粒度分类结果
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SingleLineClassification {
    /// 命中的封号/强吊/地区封锁标签（供 `preflight` 汇总展示）
    pub ban_contamination_tags: Vec<&'static str>,
    /// 是否属于实锤账号封禁或组织停用（不含 `region_unavailable`，供 `account_banned_hits` 与 `disambiguate` 共用）
    pub is_confirmed_account_ban: bool,
    /// 是否明确为组织级停用（`organization_disabled`）而非个人主号封禁
    pub is_organization_disabled: bool,
    /// 命中的身份认证实锤标签（`portal_verification` / `persona_kyc_verification`）
    pub verify_confirmed_tags: Vec<&'static str>,
    /// 是否仅命中无害 withpersona 静态资源/CDN/SDK 或否定/已完成上下文（弱线索，不计入 portal_verify_hits）
    pub is_weak_persona_clue: bool,
    /// 是否命中普通 `400 invalid_grant` 会话失效（非封号，降级为 `warn`）
    pub is_plain_invalid_grant_warn: bool,
    /// 是否命中模糊 OAuth 权限边界 / KYC 待核提示（`len=164`/`len=156` 或 `fresh exchange failed`）
    pub is_kyc_or_perm_notice: bool,
}

/// 对**单行** Claude 日志执行统一词法分类（严禁向本函数传入跨行拼接文本）
pub fn classify_claude_log_line(raw_line: &str) -> SingleLineClassification {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return SingleLineClassification::default();
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut out = SingleLineClassification::default();

    let hit_acct_banned = has_affirmative_keyword(&lower, "account_banned")
        || lower.contains("this account has been disabled")
        || lower.contains("your account has been disabled");
    let hit_acct_suspended = has_affirmative_keyword(&lower, "account_suspended");
    let hit_org_disabled = has_affirmative_keyword(&lower, "organization_disabled")
        || lower.contains("this organization has been disabled");
    let hit_ban_evasion = has_affirmative_keyword(&lower, "ban_evasion");
    let hit_signups_disabled = has_affirmative_keyword(&lower, "signups_disabled");
    let hit_region = has_affirmative_keyword(&lower, "region_unavailable")
        || lower.contains("claude isn't available in your region");
    let hit_oauth_revoked =
        has_affirmative_keyword(&lower, "oauth token revoked") && has_affirmative_keyword(&lower, "revoked");
    let hit_forced_revocation = is_forced_renewal_revocation_line(&lower);
    let hit_ig_revoked = is_invalid_grant_with_revocation(&lower);
    let hit_perm_130_123 = has_affirmative_keyword(&lower, "permission_error")
        && (has_exact_len_token(&lower, 130) || has_exact_len_token(&lower, 123));

    if hit_acct_banned {
        out.ban_contamination_tags.push("account_banned");
    }
    if hit_acct_suspended {
        out.ban_contamination_tags.push("account_suspended");
    }
    if hit_org_disabled {
        out.ban_contamination_tags.push("organization_disabled");
    }
    if hit_region {
        out.ban_contamination_tags.push("region_unavailable");
    }
    if hit_ban_evasion {
        out.ban_contamination_tags.push("ban_evasion");
    }
    if hit_signups_disabled {
        out.ban_contamination_tags.push("signups_disabled");
    }
    if hit_oauth_revoked {
        out.ban_contamination_tags.push("oauth_token_revoked");
    }
    if hit_ig_revoked {
        out.ban_contamination_tags.push("oauth_invalid_grant");
    }
    if hit_forced_revocation {
        out.ban_contamination_tags.push("forced_token_revocation");
    }
    if hit_perm_130_123 {
        out.ban_contamination_tags.push("oauth_403_revoked_permission");
    }

    out.is_confirmed_account_ban = hit_acct_banned
        || hit_acct_suspended
        || hit_org_disabled
        || hit_ban_evasion
        || hit_signups_disabled
        || hit_oauth_revoked
        || hit_forced_revocation
        || hit_ig_revoked
        || hit_perm_130_123;
    out.is_organization_disabled = hit_org_disabled
        && !hit_acct_banned
        && !hit_acct_suspended
        && !hit_ban_evasion;

    // 身份认证实锤（排除 `"verification_required": false` 等布尔假值）
    let hit_portal = lower.contains("portal.anthropic.com/verify")
        || lower.contains("can't receive replies from claude")
        || has_affirmative_keyword(&lower, "verification_portal")
        || has_affirmative_keyword(&lower, "verification_required")
        || has_affirmative_keyword(&lower, "identity_verification_required");
    if hit_portal {
        out.verify_confirmed_tags.push("portal_verification");
    }

    let compact_no_space: String = lower.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let hit_kyc_json_blocked = compact_no_space.contains("\"kyc_status\":\"pending\"")
        || compact_no_space.contains("\"kyc_status\":\"required\"")
        || compact_no_space.contains("\"kyc_status\":\"expired\"")
        || compact_no_space.contains("\"kyc_status\":\"failed\"");
    let (withpersona_blocking, withpersona_weak) = classify_withpersona_context(&lower);
    let hit_persona = withpersona_blocking
        || has_affirmative_keyword(&lower, "persona_kyc")
        || has_affirmative_keyword(&lower, "persona_verification")
        || has_affirmative_keyword(&lower, "persona_inquiry")
        || has_affirmative_keyword(&lower, "kyc_required")
        || has_affirmative_keyword(&lower, "kyc_expired")
        || has_affirmative_keyword(&lower, "kyc_blocked")
        || has_affirmative_keyword(&lower, "kyc_pending")
        || hit_kyc_json_blocked;
    if hit_persona {
        out.verify_confirmed_tags.push("persona_kyc_verification");
    } else if withpersona_weak && out.verify_confirmed_tags.is_empty() {
        out.is_weak_persona_clue = true;
    }

    out.is_plain_invalid_grant_warn =
        !out.is_confirmed_account_ban && is_plain_invalid_grant_session_expired(&lower);
    out.is_kyc_or_perm_notice = (has_affirmative_keyword(&lower, "permission_error")
        && (has_exact_len_token(&lower, 164) || has_exact_len_token(&lower, 156)))
        || (lower.contains("fresh exchange failed") && lower.contains("auth_error"));

    out
}

/// 判断单个含 `withpersona` 的 URL/token 是否为静态资源或 CDN 脚本（兼容 `?query`/`#hash`）
fn is_static_withpersona_token(tok: &str) -> bool {
    let authority = tok.split_once("://").map_or(tok, |(_, tail)| tail)
        .trim_start_matches('/').split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('=').next().unwrap_or_default().split(':').next().unwrap_or_default();
    if host == "cdn.withpersona.com" {
        return true;
    }
    let path_part = tok.split(['?', '#']).next().unwrap_or(tok);
    [
        ".js", ".mjs", ".css", ".svg", ".png", ".webp", ".ico", ".woff", ".woff2", ".map",
    ]
    .iter()
    .any(|ext| path_part.ends_with(ext))
}

/// 剥离行内 URL（含 `http://`/`https://`/`//`、带端口/路径/查询/fragment 的 `withpersona.com`、
/// 无引号 KV 相对路径 `path=/...?...` 与 `/path#frag`），杜绝 URL 片段污染完成短语与 KV 判定
fn strip_http_urls(lower: &str) -> String {
    let normalized = lower;
    let mut out = String::with_capacity(normalized.len());
    let is_delim = |c: char| {
        c.is_ascii_whitespace()
            || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '{' | '}')
    };
    let is_url_val = |v: &str| -> bool {
        let wp_with_suffix = v.find("withpersona.com").is_some_and(|p| {
            let after = &v[p + "withpersona.com".len()..];
            after.starts_with(['/', '?', '#', ':'])
        });
        v.contains("http://")
            || v.contains("https://")
            || v.starts_with("//")
            || wp_with_suffix
            || (v.starts_with('/') && (v.contains('?') || v.contains('#') || v[1..].contains('/')))
    };
    let mut rest = normalized;
    while let Some(ch) = rest.chars().next() {
        if is_delim(ch) {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
            continue;
        }
        let end = rest.find(is_delim).unwrap_or(rest.len());
        let tok = &rest[..end];
        let val_is_url = tok.split_once('=').is_some_and(|(_, v)| is_url_val(v))
            || tok.split_once(':').is_some_and(|(_, v)| is_url_val(v));
        if is_url_val(tok) || val_is_url {
            out.push(' ');
        } else {
            out.push_str(tok);
        }
        rest = &rest[end..];
    }
    out
}

/// 检查原始串/紧凑串中是否命中显式 KYC/Persona 键值清除项：
/// - 传入已剥离 URL 的串，杜绝 `?inquiry_status=completed` 等查询参数干扰；
/// - JSON 带引号形式匹配去空白紧凑串；无引号 `key=val` / `key: val` 形式直接在原始串上做词边界匹配。
fn has_compact_kyc_cleared_kv(lower: &str, compact: &str) -> bool {
    const STATUS_VALS: &[&str] = &["verified", "approved", "completed", "passed", "cleared"];
    let bytes = lower.as_bytes();
    let has_unquoted_kv = |key: &str, val: &str| -> bool {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(key) {
            let ks = from + rel;
            let ke = ks + key.len();
            from = ke;
            let prev_ok = ks == 0
                || (!bytes[ks - 1].is_ascii_alphanumeric()
                    && bytes[ks - 1] != b'_'
                    && !matches!(bytes[ks - 1], b'?' | b'&' | b'#'));
            if !prev_ok {
                continue;
            }
            let after_key = lower[ke..].trim_start_matches([' ', '\t']);
            let Some(after_sep) = after_key.strip_prefix(['=', ':']) else {
                continue;
            };
            let val_slice = after_sep.trim_start_matches([' ', '\t', '"', '\'']);
            if let Some(rest) = val_slice.strip_prefix(val) {
                let next_ok = rest.is_empty()
                    || (!rest.as_bytes()[0].is_ascii_alphanumeric() && rest.as_bytes()[0] != b'_');
                if next_ok {
                    return true;
                }
            }
        }
        false
    };
    for key in ["kyc_status", "persona_status", "inquiry_status", "verification_status"] {
        for val in STATUS_VALS {
            if compact.contains(&format!("\"{key}\":\"{val}\"")) || has_unquoted_kv(key, val) {
                return true;
            }
        }
    }
    for key in ["verification_required", "kyc_required", "persona_kyc"] {
        if compact.contains(&format!("\"{key}\":false")) || has_unquoted_kv(key, "false") {
            return true;
        }
    }
    false
}

/// 只接受明确身份主语，通用结果须来自 Persona 回调。
fn has_persona_cleared_phrase(clause: &str, callback: bool) -> bool {
    ["verified", "approved", "completed", "passed", "cleared"].iter().any(|word| {
        ["persona verification", "kyc verification", "identity verification", "withpersona verification"]
            .iter().any(|subject| has_affirmative_keyword(clause, &format!("{subject} {word}")))
            || (callback && ["inquiry ", "event=inquiry.", "status=", "inquiry status="]
                .iter().any(|label| has_affirmative_keyword(clause, &format!("{label}{word}"))))
    })
}

/// 拆分裸 `withpersona` 为「明确阻断/待验证语义」与「无害静态资源/CSP/否定/已完成弱线索」
/// 优先级：纯 CSP → 精准否定/已通过 → 静态资源/资源提示 → 显式验证入口或明确阻断词。
fn classify_withpersona_context(lower: &str) -> (bool, bool) {
    if !lower.contains("withpersona") {
        return (false, false);
    }
    // a) 纯 CSP 放行策略独立判定（不以 !has_explicit_verify_entry 为前提）
    let normalized = lower.replace("\\/", "/");
    let lower = normalized.as_str();
    let stripped = strip_http_urls(lower);
    let has_csp_directive = [
        "content-security-policy",
        "connect-src",
        "frame-src",
        "script-src",
        "default-src",
        "child-src",
    ]
    .iter()
    .any(|k| stripped.split_ascii_whitespace().any(|token| token.trim_end_matches(':') == *k));
    let has_csp_action_or_block = [
        "navigation", "redirect", "blocked", "error", "failed", "required", "pending", "expired",
    ]
    .iter()
    .any(|k| has_affirmative_keyword(lower, k));
    if has_csp_directive && !has_csp_action_or_block {
        return (false, true);
    }

    // b) 精准否定/已通过判定（基于剥离 URL 后的正文，杜绝 `?status=completed` / URL 主机名借壳绕过）
    let wp_tokens: Vec<&str> = lower
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';')
        })
        .filter(|tok| tok.contains("withpersona"))
        .collect();
    let has_explicit_verify_entry = wp_tokens.iter().any(|tok| {
        !is_static_withpersona_token(tok)
            && (tok.contains("inquiry.withpersona.com") || tok.contains("withpersona.com/verify"))
    });
    let stripped_compact: String = stripped.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let clauses: Vec<&str> = stripped.split([',', ';', '|', '{', '}']).collect();
    let is_not_required_clause = |clause: &str| {
        let has_non_persona_subj = ["email", "phone", "tls", "ssl", "signature", "cert"]
            .iter()
            .any(|k| has_affirmative_keyword(clause, k));
        !has_non_persona_subj && ["verification not required", "no verification required",
            "kyc not required", "persona not required", "withpersona not required"]
            .iter().any(|phrase| has_affirmative_keyword(clause, phrase))
    };
    let has_clause_not_required = clauses.iter().any(|c| is_not_required_clause(c));
    let has_line_hard_block = ["pending", "expired", "failed", "blocked", "challenge"]
        .iter()
        .any(|k| has_affirmative_keyword(&stripped, k));
    let has_clause_affirmative_required = clauses
        .iter()
        .any(|c| has_affirmative_keyword(&c.replace("no verification required", ""), "required"));
    let has_line_explicit_block = has_line_hard_block || has_clause_affirmative_required;
    let has_line_redirect = [
        "redirect", "redirected", "redirecting", "redirect_url", "redirecturl",
    ]
    .iter()
    .any(|k| has_affirmative_keyword(&stripped, k));
    let has_persona_callback_anchor =
        has_affirmative_keyword(&stripped, "callback") || has_affirmative_keyword(&stripped, "webhook");
    let allow_generic_status = (has_persona_callback_anchor || !has_explicit_verify_entry)
        && ["persona", "withpersona", "kyc"].iter().any(|k| has_affirmative_keyword(&stripped, k));
    let has_clause_cleared = !has_line_explicit_block
        && !has_line_redirect
        && clauses
            .iter()
            .any(|c| has_persona_cleared_phrase(c, allow_generic_status));
    let has_persona_json_status_cleared = !has_line_explicit_block
        && !has_line_redirect
        && has_persona_callback_anchor && allow_generic_status
        && ["verified", "approved", "completed", "passed", "cleared"]
            .iter()
            .any(|v| stripped_compact.contains(&format!("\"status\":\"{v}\"")));
    if !has_line_explicit_block
        && !has_line_redirect
        && (has_compact_kyc_cleared_kv(&stripped, &stripped_compact)
            || has_clause_not_required
            || has_clause_cleared
            || has_persona_json_status_cleared)
    {
        return (false, true);
    }

    // c) 静态资源与显式资源提示（收紧 preload/prefetch 语境，避免 Electron 日志前缀 `[preload]` 误伤）
    let all_wp_tokens_static =
        !wp_tokens.is_empty() && wp_tokens.iter().all(|tok| is_static_withpersona_token(tok));
    let is_resource_hint = [
        "rel=\"preload\"",
        "rel='preload'",
        "rel=preload",
        "rel=\"prefetch\"",
        "rel='prefetch'",
        "rel=prefetch",
        "rel=\"preconnect\"",
        "rel='preconnect'",
        "link preload",
        "link prefetch",
        "as=\"script\"",
        "as='script'",
    ]
    .iter()
    .any(|k| lower.contains(k));
    if all_wp_tokens_static || (is_resource_hint && !has_explicit_verify_entry && !has_line_explicit_block) {
        return (false, true);
    }

    // d) 显式验证入口 URL 或明确阻断词 -> 强阻断；其余降为弱线索
    let has_blocking_cue = [
        "required", "pending", "expired", "failed", "blocked", "challenge", "verify", "inquiry",
        "redirect", "redirected", "redirecting",
    ]
    .iter()
    .any(|k| has_affirmative_keyword(lower, k));
    if has_explicit_verify_entry || has_blocking_cue {
        (true, false)
    } else {
        (false, true)
    }
}

/// 全仓唯一真源（`preflight` 单号锁与 `account_audit` 拓扑/评分 100% 同源）：
/// 判定多个 `orgId` 是否实证属于「单一本人账号（同一 `accountId`）关联多个工作空间/组织」，而非多账号混登。
pub fn is_verified_same_account_multi_org(
    merged_orgs: &[String],
    extra_account_ids: &[String],
    local: &crate::account_audit::local_scan::LocalAccountAudit,
    restricted_orgs: &[String],
    has_cross_race: bool,
    known_map: &std::collections::HashMap<String, crate::account_audit::KnownAccountMeta>,
) -> bool {
    if merged_orgs.len() <= 1
        || has_cross_race
        || local.desktop.cross_org_404_hits > 0
        || !restricted_orgs.is_empty()
        || local.desktop.account_banned_hits > 0
        || local.claude_json.internal_account_mismatch
    {
        return false;
    }

    let mut acct_prefixes: Vec<String> = Vec::new();
    let mut push_acct = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let norm: String = trimmed.chars().take(8).collect::<String>().to_ascii_lowercase();
        if !norm.is_empty() && !acct_prefixes.contains(&norm) {
            acct_prefixes.push(norm);
        }
    };
    for a in extra_account_ids {
        push_acct(a);
    }
    for a in &local.desktop.account_id_prefixes {
        push_acct(a);
    }
    if let Some(ref a) = local.claude_json.account_uuid_prefix8 {
        push_acct(a);
    }
    if acct_prefixes.len() != 1 {
        return false;
    }

    let mut distinct_emails: Vec<String> = Vec::new();
    if let Some(ref cli_em) = local.claude_json.email_masked {
        let low = cli_em.trim().to_ascii_lowercase();
        if !low.is_empty() {
            distinct_emails.push(low);
        }
    }
    for o in merged_orgs {
        if let Some(em) = known_map
            .get(&o.trim().to_ascii_lowercase())
            .and_then(|k| k.email_masked.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let low = em.to_ascii_lowercase();
            if !distinct_emails.contains(&low) {
                distinct_emails.push(low);
            }
        }
    }
    distinct_emails.len() <= 1
}

#[cfg(test)]
#[path = "log_line_classifier_tests.rs"]
mod tests;
