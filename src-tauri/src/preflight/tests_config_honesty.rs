use super::*;
use serde_json::json;
use std::collections::HashMap;

/// 构造满足全部防封规则的 Mihomo `/rules`、`/proxies` 与最新 `Script.js` 测试夹具
fn build_passing_rule_fixtures() -> (HashMap<String, Value>, Vec<Value>, String) {
    let mut proxies = HashMap::new();
    proxies.insert(
        "Claude-Fixed".to_string(),
        json!({
            "name": "Claude-Fixed",
            "type": "Selector",
            "now": "🇯🇵日本2|流媒体AI",
            "all": ["🇯🇵日本1|流媒体AI", "🇯🇵日本2|流媒体AI"]
        }),
    );
    let full_rules: Vec<Value> = build_claude_fixed_rules(true)
        .into_iter()
        .filter_map(|line| {
            let first = line.find(',')?;
            let last = line.rfind(',')?;
            if last <= first {
                return None;
            }
            Some(json!({
                "type": &line[..first],
                "payload": &line[first + 1..last],
                "proxy": &line[last + 1..]
            }))
        })
        .collect();
    let (fresh_script, _) = merge_clash_override_script(None, true);
    (proxies, full_rules, fresh_script)
}

#[test]
fn f7_missing_dns_ipv6_and_find_process_mode_never_label_fake_ok_and_do_not_block_pass() {
    let (proxies, full_rules, fresh_script) = build_passing_rule_fixtures();
    let cfg_unreported = MihomoConfigs {
        mixed_port: 7890,
        ipv6: false,
        tun_enable: true,
        dns_enhanced_mode: "unreported".into(),
        mode: "rule".into(),
        dns_ipv6: None,
        find_process_mode: None,
    };

    let (item, _node, passed, danger, _audit) = probe_group_and_rules_with_script(
        Some(&proxies),
        Some(&full_rules),
        Some(&cfg_unreported),
        Some("🇯🇵日本2|流媒体AI"),
        true,
        Some(&fresh_script),
    );

    assert_eq!(item.status, CheckStatus::Ok, "未上报字段不应阻断通过判定: {}", item.summary);
    assert!(passed);
    assert!(!danger);

    // 定位 evidence 最后一行，精确校验 find-process-mode 与 dns.ipv6 详情文案均不含 "(OK)"
    let cfg_line = item
        .evidence
        .lines()
        .find(|l| l.contains("find-process-mode:") && l.contains("dns.ipv6:"))
        .expect("evidence 必须包含 find-process-mode 与 dns.ipv6 摘要行");
    let (_, fpm_and_rest) = cfg_line.split_once("find-process-mode:").unwrap();
    let (fpm_part, _) = fpm_and_rest.split_once("| ipv6:").unwrap();
    let (_, dns_v6_part) = cfg_line.split_once("dns.ipv6:").unwrap();

    assert!(
        fpm_part.contains("未上报"),
        "find-process-mode 缺失时应标注未上报: {fpm_part}"
    );
    assert!(
        !fpm_part.contains("(OK)"),
        "find-process-mode 缺失时绝不能标假 (OK): {fpm_part}"
    );
    assert!(
        dns_v6_part.contains("未上报（以实测 DNS 为准）"),
        "dns.ipv6 缺失时应标注未上报（以实测 DNS 为准）: {dns_v6_part}"
    );
    assert!(
        !dns_v6_part.contains("(OK)"),
        "dns.ipv6 缺失时绝不能标假 (OK): {dns_v6_part}"
    );
}
