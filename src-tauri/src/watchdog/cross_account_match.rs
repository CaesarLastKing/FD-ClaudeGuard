//! C5：严格 HTTP 404 状态语义匹配（避免时间戳毫秒 `.404Z`、UUID 片段、端口号或耗时数字触发“账号连坐”误报）。

use regex::Regex;
use std::sync::OnceLock;

/// 判断已转小写的日志行是否表达 HTTP 404 状态语义（排除毫秒 `.404Z`、UUID 片段、`len=404`、`latency=404ms` 等无关数字）
pub(crate) fn has_http_404_status_semantics(lower: &str) -> bool {
    static HTTP_404_RE: OnceLock<Regex> = OnceLock::new();
    let re = HTTP_404_RE.get_or_init(|| {
        Regex::new(
            r"(?:\b(?:http(?:/\d(?:\.\d)?)?|status(?:_?code)?|returned|responded(?:\s+with)?|failed(?:\s+with)?|error|err|code)\s*[:=]?\s*404\b|\b404\s+(?:not\s+found|not_found|error|status)\b|(?:^|[\s,])\(\s*404\s*\)(?:$|[\s,.;]))",
        )
        .expect("valid http 404 regex")
    });
    re.is_match(lower)
}

/// 统一判定单行小写日志是否命中跨账号 Org 404 异步竞态（账号连坐高危）
pub(crate) fn is_cross_account_org_404_line(lower: &str) -> bool {
    lower.contains("sessionkey names a different account")
        || (lower.contains("orgid") && has_http_404_status_semantics(lower))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchdog::{audit_log_text_for_accounts, parse_log_line, AccountLogAudit};

    #[test]
    fn c5_excludes_timestamp_millis_uuid_and_non_http_404_numbers() {
        let false_positives = [
            "2026-11-24T01:42:49.404Z [info] [oauth-v2] using cached token for orgId=11111111-2222-4333-8444-555555555555",
            "2026-11-24 01:42:49,404 [info] refreshed profile orgId=11111111",
            "2026-11-24 01:42:49 [info] using cached token for orgId=a4042ea6-404b-4404-8404-123456789404",
            "2026-11-24 01:42:49 [info] orgId=11111111 latency=404ms bytes=1404",
            "2026-11-24 01:42:49 [info] orgId=11111111 len=404 pid=4040 port=127.0.0.1:404",
        ];
        for line in false_positives {
            let lower = line.to_lowercase();
            assert!(
                !is_cross_account_org_404_line(&lower),
                "非 HTTP 404 语义绝不得误报账号连坐: {line}"
            );
            let parsed = parse_log_line("main.log", 10, line);
            assert!(
                parsed.as_ref().map(|e| e.tag.as_str()) != Some("账号连坐"),
                "parse_log_line 误报账号连坐: {line} -> {parsed:?}"
            );
            let mut audit = AccountLogAudit::default();
            audit_log_text_for_accounts(line, &mut audit);
            assert!(
                audit.cross_account_hits.is_empty(),
                "audit_log_text_for_accounts 误报 cross_account_hits: {line}"
            );
        }
    }

    #[test]
    fn c5_matches_real_http_404_with_orgid_and_sessionkey_mismatch() {
        let true_positives = [
            "2026-11-23 13:00:24 [warn] sessionKey names a different account than flow orgId=7aacf131 (404)",
            "2026-11-23 13:00:24 [warn] GET /api/organizations orgId=7aacf131 returned 404",
            "2026-11-23 13:00:24 [error] request for orgId=7aacf131 failed with status=404",
            "2026-11-23 13:00:24 [error] orgId=7aacf131 HTTP/1.1 404 Not Found",
            "2026-11-23 13:00:24 [error] orgId=7aacf131 status_code: 404",
            "2026-11-23 13:00:24 [warn] flow orgId=7aacf131 (404)",
        ];
        for line in true_positives {
            let lower = line.to_lowercase();
            assert!(
                is_cross_account_org_404_line(&lower),
                "真实 HTTP 404 + orgId 必须命中账号连坐: {line}"
            );
            let parsed = parse_log_line("main.log", 12, line).expect("must emit LogEvent");
            assert_eq!(parsed.tag, "账号连坐", "line={line}");
            assert_eq!(parsed.level, "fail", "line={line}");
            let mut audit = AccountLogAudit::default();
            audit_log_text_for_accounts(line, &mut audit);
            assert_eq!(audit.cross_account_hits.len(), 1, "line={line}");
        }
    }
}
