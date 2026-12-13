use super::*;
use chrono::FixedOffset;

#[test]
fn fix03_timestamp_parser_eliminates_8h_utc_shift_for_bracketed_z_colon_and_compact_offset() {
    let utc_plus_8 = FixedOffset::east_opt(8 * 3600).unwrap();

    // 1. Electron 标准 [2026-12-13T08:15:30.123Z] 格式（曾因前导 '[' 漏转时区导致 8h 偏移）
    let (disp1, ms1) = parse_claude_log_timestamp_with_offset(
        "[2026-12-13T08:15:30.123Z] [warn] [oauth-v2] check",
        utc_plus_8,
    )
    .expect("bracketed UTC timestamp");
    assert_eq!(disp1, "2026-12-13 16:15:30");
    assert!(ms1.is_some());

    // 2. 尾随冒号 2026-12-13T08:15:30.123Z: WARN 格式（曾因 token 末尾 ':' 导致 RFC3339 解析失败掉回原文）
    let (disp2, ms2) = parse_claude_log_timestamp_with_offset(
        "2026-12-13T08:15:30.123Z: WARN token refresh check",
        utc_plus_8,
    )
    .expect("Z-colon UTC timestamp");
    assert_eq!(disp2, "2026-12-13 16:15:30");
    assert_eq!(ms1, ms2);

    // 3. 紧凑时区偏移 +0800 格式
    let (disp3, ms3) = parse_claude_log_timestamp_with_offset(
        "2026-12-13T16:15:30.123+0800 INFO desktop ready",
        utc_plus_8,
    )
    .expect("compact +0800 timestamp");
    assert_eq!(disp3, "2026-12-13 16:15:30");
    assert_eq!(ms1, ms3);
}

#[test]
fn fix03_mcp_log_filename_detection_covers_paths_and_variants() {
    assert!(is_mcp_log_filename("mcp.log"));
    assert!(is_mcp_log_filename("mcp-server-filesystem.log"));
    assert!(is_mcp_log_filename(r"C:\Users\demo\AppData\Roaming\Claude\logs\mcp-git.log"));
    assert!(!is_mcp_log_filename("main.log"));
    assert!(!is_mcp_log_filename("claude.ai-web.log"));
    assert!(!is_mcp_log_filename("cowork_vm_node.log"));
}

#[test]
fn fix03_classifier_rejects_json_false_forced_renewal_success_len1300_and_downgrades_plain_invalid_grant() {
    // 反例 1：JSON 布尔假值绝不触发封号或验证
    let r_false = classify_claude_log_line(
        r#"2026-12-13T08:00:00Z [info] bootstrap flags: {"account_banned":false,"account_suspended": false, "organization_disabled":false,"verification_required":false}"#,
    );
    assert!(!r_false.is_confirmed_account_ban);
    assert!(r_false.ban_contamination_tags.is_empty());
    assert!(r_false.verify_confirmed_tags.is_empty());

    // 反例 2：成功续期 forced_renewal succeeded 绝不触发封号
    let r_renew_ok = classify_claude_log_line(
        "2026-12-13T08:01:00Z [info] [oauth-v2] token refresh (forced_renewal) succeeded",
    );
    assert!(!r_renew_ok.is_confirmed_account_ban);
    assert!(r_renew_ok.ban_contamination_tags.is_empty());

    // 正例 2b：a live token was expired early + forced_renewal 必须触发强吊封号
    let r_renew_revoked = classify_claude_log_line(
        "2026-12-13T08:02:00Z [error] a live token was expired early during forced_renewal",
    );
    assert!(r_renew_revoked.is_confirmed_account_ban);
    assert!(r_renew_revoked
        .ban_contamination_tags
        .contains(&"forced_token_revocation"));

    // 反例 3：permission_error + len=1300 / len=1234 绝不误命中 len=130 / len=123
    let r_len_1300 = classify_claude_log_line(
        "2026-12-13T08:03:00Z [warn] permission_error payload len=1300 status=403",
    );
    assert!(!r_len_1300.is_confirmed_account_ban);
    assert!(r_len_1300.ban_contamination_tags.is_empty());

    // 正例 3b：permission_error + 精确 len=130) 命中强吊
    let r_len_130 = classify_claude_log_line(
        "2026-12-13T08:03:05Z [error] authorize returned 403 permission_error (len=130)",
    );
    assert!(r_len_130.is_confirmed_account_ban);
    assert!(r_len_130
        .ban_contamination_tags
        .contains(&"oauth_403_revoked_permission"));

    // 反例 4：单独的 400 invalid_grant（无 revoked/banned/disabled）降级为会话失效 warn，绝不算封号
    let r_plain_ig = classify_claude_log_line(
        "2026-12-13T08:04:00Z [warn] OAuth refresh returned 400 invalid_grant (refresh token expired)",
    );
    assert!(!r_plain_ig.is_confirmed_account_ban);
    assert!(r_plain_ig.ban_contamination_tags.is_empty());
    assert!(r_plain_ig.is_plain_invalid_grant_warn);

    // 正例 4b：伴随 revoked 的 400 invalid_grant 仍识别为强吊封号
    let r_revoked_ig = classify_claude_log_line(
        "2026-12-13T08:04:10Z [error] OAuth refresh returned 400 invalid_grant: token has been revoked",
    );
    assert!(r_revoked_ig.is_confirmed_account_ban);
    assert!(!r_revoked_ig.is_plain_invalid_grant_warn);

    // 正例 5：organization_disabled 精确标记为组织级停用
    let r_org_dis = classify_claude_log_line(
        r#"2026-12-13T08:05:00Z [error] {"error":{"details":{"error_code":"organization_disabled"}}}"#,
    );
    assert!(r_org_dis.is_confirmed_account_ban);
    assert!(r_org_dis.is_organization_disabled);
}

#[test]
fn f2_negated_revoked_never_false_bans_and_never_masks_coexisting_affirmative_ban() {
    // 1. 400 invalid_grant 配 JSON "revoked":false 或 KV revoked=false -> 仅普通会话失效提醒，严禁判封号
    for line in [
        r#"2026-12-13T09:00:00Z [warn] OAuth 400 invalid_grant {"revoked":false,"reason":"expired"}"#,
        "2026-12-13T09:00:01Z [warn] OAuth 400 invalid_grant revoked=false",
        "2026-12-13T09:00:02Z [warn] OAuth 400 invalid_grant (token not revoked)",
        "2026-12-13T09:00:03Z [warn] OAuth 400 invalid_grant: token has not been revoked",
    ] {
        let r = classify_claude_log_line(line);
        assert!(
            !r.is_confirmed_account_ban,
            "否定吊销行严禁误判为确认封禁: {line}"
        );
        assert!(r.ban_contamination_tags.is_empty());
        assert!(r.is_plain_invalid_grant_warn);
    }

    // 2. forced_renewal 配 revoked=false / "failed":false -> 严禁认定吊销封禁
    for line in [
        "2026-12-13T09:01:00Z [info] forced_renewal check: revoked=false",
        r#"2026-12-13T09:01:01Z [info] {"event":"forced_renewal","revoked":false,"failed":false}"#,
        "2026-12-13T09:01:02Z [info] forced_renewal token was not revoked",
    ] {
        let r = classify_claude_log_line(line);
        assert!(
            !r.is_confirmed_account_ban,
            "forced_renewal 否定吊销行严禁误判为封禁: {line}"
        );
        assert!(r.ban_contamination_tags.is_empty());
    }

    // 3. 肯定证据（revoked=true / "revoked": true）仍准确识别为封禁
    for line in [
        r#"2026-12-13T09:02:00Z [error] 400 invalid_grant {"revoked":true}"#,
        r#"2026-12-13T09:02:01Z [error] {"event":"forced_renewal","revoked":true}"#,
    ] {
        let r = classify_claude_log_line(line);
        assert!(r.is_confirmed_account_ban, "肯定吊销行必须判定为封禁: {line}");
    }

    // 4. 共存防掩盖：同一行内否定字段绝不可掩盖另一处独立肯定风险！
    for line in [
        r#"2026-12-13T09:03:00Z [error] 400 invalid_grant {"revoked":false,"account_banned":true}"#,
        "2026-12-13T09:03:01Z [error] 400 invalid_grant old_token not revoked, current token revoked=true",
        "2026-12-13T09:03:02Z [error] forced_renewal prev not revoked; oauth token revoked",
        // P1 回归：前序 JSON/KV 字段值为 "no"/"not"/"never"（含不同引号与分隔符）绝不可跨字段污染后继肯定字段！
        r#"2026-12-13T09:04:00Z [error] {"message":"no","account_banned":true}"#,
        r#"2026-12-13T09:04:01Z [error] {"note":"not","organization_disabled":true}"#,
        r#"2026-12-13T09:04:02Z [error] 400 invalid_grant {"note":"no","revoked":true}"#,
        "2026-12-13T09:04:03Z [error] 400 invalid_grant note=no, revoked=true",
        "2026-12-13T09:04:04Z [error] 400 invalid_grant note='no' revoked=true",
        "2026-12-13T09:04:05Z [error] 400 invalid_grant retry: no, oauth token revoked",
        "2026-12-13T09:04:06Z [error] forced_renewal fallback=no; revoked",
        "2026-12-13T09:04:07Z [error] 400 invalid_grant note='no ' revoked",
        "2026-12-13T09:04:08Z [error] 400 invalid_grant 状态：no，revoked",
        "2026-12-13T09:04:09Z [error] 400 invalid_grant 🚨revoked",
    ] {
        let r = classify_claude_log_line(line);
        assert!(
            r.is_confirmed_account_ban,
            "同行前序否定值或跨字段 no 不得掩盖独立肯定封禁证据: {line}"
        );
    }

    // 5. 多字节中文/Unicode 符号（✗ / — / ： / ， / Emoji）及单引号包裹自然语言否定均零 panic 且语义精确
    for neg_line in [
        "2026-12-13T09:05:00Z [warn] 400 invalid_grant 状态：token isn't revoked",
        "2026-12-13T09:05:01Z [warn] 400 invalid_grant 'not revoked'",
        "2026-12-13T09:05:02Z [warn] ✗ permission_error payload len=1300",
    ] {
        let r = classify_claude_log_line(neg_line);
        assert!(!r.is_confirmed_account_ban, "不应误判封禁: {neg_line}");
    }
    for pos_line in [
        "2026-12-13T09:05:10Z [error] ✗ permission_error (len=130)",
        "2026-12-13T09:05:11Z [error] OAuth 400 invalid_grant — token disabled",
        "2026-12-13T09:05:12Z [error] 刷新失败：forced_renewal failed",
    ] {
        let r = classify_claude_log_line(pos_line);
        assert!(r.is_confirmed_account_ban, "多字节符号后肯定封禁必须命中: {pos_line}");
    }
}

#[test]
fn a2_full_128_matrix_notes_including_disabled_never_false_ban_or_mask_real_flags() {
    // 严格复现四轮审核汇总 128 组组合：8 种备注 × 4 个关键字段 × 2 个布尔值 × 2 种键序 = 128 例
    let notes = [
        "ok",
        "no",
        "not",
        "never",
        "without",
        "disabled",
        "retry disabled",
        "none",
    ];
    let fields = [
        "revoked",
        "account_banned",
        "account_suspended",
        "organization_disabled",
    ];
    let mut total_cases = 0usize;
    for note in notes {
        for field in fields {
            for val in [false, true] {
                for note_first in [true, false] {
                    total_cases += 1;
                    let line = if note_first {
                        format!(
                            r#"2026-12-13T10:00:00Z [warn] {{"status":400,"error":"invalid_grant","note":"{note}","{field}":{val}}}"#
                        )
                    } else {
                        format!(
                            r#"2026-12-13T10:00:00Z [warn] {{"status":400,"error":"invalid_grant","{field}":{val},"note":"{note}"}}"#
                        )
                    };
                    let r = classify_claude_log_line(&line);
                    if val {
                        assert!(
                            r.is_confirmed_account_ban,
                            "128 矩阵肯定例不得漏报: {line}"
                        );
                    } else {
                        assert!(
                            !r.is_confirmed_account_ban,
                            "128 矩阵否定例（含 note=disabled）不得误报封禁: {line}"
                        );
                        assert!(
                            r.is_plain_invalid_grant_warn,
                            "128 矩阵否定例应归为普通 invalid_grant 会话失效提醒: {line}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(total_cases, 128);
}
