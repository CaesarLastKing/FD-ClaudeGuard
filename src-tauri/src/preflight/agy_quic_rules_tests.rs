//! `agy_quic_rules.rs` 单元测试与 R2-P1-9 回归对抗套件（独立拆分以守住生产模块 1000 行体积红线）。

#[cfg(test)]
mod cases {
use super::super::*;

#[test]
fn agy_quic_rules_order_is_after_claude_and_telemetry_and_before_google_domains() {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(
        "proxies:\n  - name: US-01\n    type: ss\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [US-01]\nrules:\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,PROXY\n",
    )
    .unwrap();
    crate::preflight::inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
    let rules: Vec<String> = doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();

    // 绝不抢占 Claude 第 1 顺位
    let claude_first_idx = rules
        .iter()
        .position(|r| r.contains("anthropic.com") || r.contains("claude.ai"))
        .expect("应含 Claude 规则");
    let agy_telemetry_idx = rules
        .iter()
        .rposition(|r| r.contains("businessaicode.googleapis.com"))
        .expect("应含 AGY 遥测拦截规则");
    let google_dom_idx = rules
        .iter()
        .position(|r| r == "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed")
        .expect("应含 cloudcode-pa 域名规则");
    let agy_proc_idx = rules
        .iter()
        .position(|r| r == "PROCESS-NAME,agy.exe,Claude-Fixed")
        .expect("应含 agy.exe 进程规则");

    for &q in AGY_QUIC_REJECT_RULES {
        let idx = rules
            .iter()
            .position(|r| r == q)
            .unwrap_or_else(|| panic!("注入结果缺少 AGY QUIC 规则: {q}"));
        assert!(idx > claude_first_idx, "AGY QUIC 规则不得抢占 Claude 顺位: {q}");
        assert!(idx > agy_telemetry_idx, "AGY QUIC 规则应在 AGY 遥测拦截之后: {q}");
        assert!(idx < google_dom_idx, "AGY QUIC 规则应在 Google/AGY 域名规则之前: {q}");
        assert!(idx < agy_proc_idx, "AGY QUIC 规则应在 AGY 进程规则之前: {q}");
    }
}

#[test]
fn rollback_strips_all_agy_quic_reject_rules_cleanly() {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(
        "proxies:\n  - name: US-01\n    type: ss\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [US-01]\nrules:\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,PROXY\n",
    )
    .unwrap();
    crate::preflight::inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
    let injected_yaml = serde_yaml::to_string(&doc).unwrap();
    let (stripped_yaml, changed) =
        crate::rollback::strip_claude_from_clash_yaml_with_baseline(&injected_yaml, None).unwrap();
    assert!(changed);
    let stripped_doc: serde_yaml::Value = serde_yaml::from_str(&stripped_yaml).unwrap();
    let remaining: Vec<String> = stripped_doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    for &q in AGY_QUIC_REJECT_RULES {
        assert!(
            !remaining.iter().any(|r| r == q),
            "撤回后不得残留 AGY QUIC 规则: {q}"
        );
    }
    assert!(remaining.iter().any(|r| r == "DOMAIN-SUFFIX,example.com,PROXY"));
}

#[test]
fn override_js_matches_rust_agy_quic_reject_rules_one_to_one() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    for &q in AGY_QUIC_REJECT_RULES {
        assert!(
            js_src.contains(q),
            "clash-scripts/claude-verge-override.js 缺少规则: {q}"
        );
    }
    // 新版脚本通过漂移校验；若剥离 cloudcode-pa QUIC 规则必须触发升级漂移提示
    assert_eq!(crate::preflight::detect_script_js_drift(Some(js_src), true), None);
    let without_agy_quic = js_src.replace(
        "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",",
        "",
    );
    let drift = crate::preflight::detect_script_js_drift(Some(&without_agy_quic), true)
        .expect("缺少 cloudcode-pa.googleapis.com QUIC 规则必须触发漂移检测");
    assert!(drift.contains("cloudcode-pa.googleapis.com"), "漂移提示={drift}");
}

#[test]
fn script_drift_blocks_inline_comment_spoofing_and_preserves_urls() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let stripped = strip_js_comments_safe(
        "const u = \"https://example.com//keep\"; // \"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\"\n",
    );
    assert!(stripped.contains("https://example.com//keep"), "字符串内 // 不得被误截断: {stripped}");
    assert!(!stripped.contains("cloudcode-pa.googleapis.com"), "行尾 // 注释必须剥离: {stripped}");

    // 将真实的 cloudcode-pa QUIC 规则删去，改为藏在行尾注释里进行欺骗 -> 必须拦截
    let spoofed = js_src.replace(
        "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",",
        "// \"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",\n  \"DOMAIN-SUFFIX,dummy-anchor.invalid,PROXY\", // \"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\"",
    );
    assert!(
        detect_agy_quic_script_drift(&spoofed).is_some(),
        "行尾 // 注释欺骗必须被 detect_agy_quic_script_drift 拦截"
    );
    assert!(
        crate::preflight::detect_script_js_drift(Some(&spoofed), true).is_some(),
        "行尾 // 注释欺骗必须被 detect_script_js_drift 拦截"
    );
}

#[test]
fn script_drift_blocks_reversed_domain_and_process_rule_order() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let dom_quic = "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",";
    let dom_allow = "\"DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed\",";
    let reversed_dom = js_src
        .replace(dom_quic, "")
        .replace(dom_allow, &format!("{dom_allow}\n  {dom_quic}"));
    let dom_err = detect_agy_quic_script_drift(&reversed_dom)
        .expect("域名 QUIC 规则排在 DOMAIN-SUFFIX 放行规则之后必须拦截");
    assert!(dom_err.contains("顺位倒置"), "实际={dom_err}");

    let proc_quic = "\"AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,agy.exe)),REJECT\",";
    let proc_allow = "\"PROCESS-NAME,agy.exe,Claude-Fixed\",";
    let reversed_proc = js_src
        .replace(proc_quic, "")
        .replace(proc_allow, &format!("{proc_allow}\n  {proc_quic}"));
    let proc_err = detect_agy_quic_script_drift(&reversed_proc)
        .expect("进程 QUIC 规则排在 PROCESS-NAME 放行规则之后必须拦截");
    assert!(proc_err.contains("顺位倒置"), "实际={proc_err}");
}

#[test]
fn rule_dedup_key_preserves_process_name_case_and_dedups_same_case_variants() {
    let upper_agy = "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Antigravity.exe)),REJECT";
    let lower_agy = "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,antigravity.exe)),REJECT";
    assert_ne!(
        rule_dedup_key(upper_agy),
        rule_dedup_key(lower_agy),
        "成对大小写进程规则 Antigravity.exe 与 antigravity.exe 必须生成不同去重键"
    );
    let upper_gem = "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Gemini.exe)),REJECT";
    let lower_gem = "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,gemini.exe)),REJECT";
    assert_ne!(
        rule_dedup_key(upper_gem),
        rule_dedup_key(lower_gem),
        "成对大小写进程规则 Gemini.exe 与 gemini.exe 必须生成不同去重键"
    );

    // 同大小写进程名带空格 / 小写关键字 / REJECT-DROP 变体仍能正确去重
    let spaced_variant =
        "and, ((network, udp), (dst-port, 443), (process-name, Antigravity.exe )), REJECT-DROP";
    assert_eq!(rule_dedup_key(upper_agy), rule_dedup_key(spaced_variant));

    // 域名类 QUIC 规则依然完全忽略大小写去重
    assert_eq!(
        rule_dedup_key("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT"),
        rule_dedup_key("and, ((network, udp), (dst-port, 443), (domain-suffix, CLOUDCODE-PA.GOOGLEAPIS.COM)), REJECT-DROP"),
    );

    // AGY_QUIC_REJECT_RULES 全部 14 条规则必须全部产生互异去重键
    let unique_keys: HashSet<String> = AGY_QUIC_REJECT_RULES
        .iter()
        .map(|r| rule_dedup_key(r))
        .collect();
    assert_eq!(unique_keys.len(), AGY_QUIC_REJECT_RULES.len());
}

#[test]
fn compact_dedup_prevents_duplicate_injection_for_case_space_and_reject_drop_variants() {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(
        "proxies:\n  - name: US-01\n    type: ss\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [US-01]\nrules:\n  - \"and, ((network, udp), (dst-port, 443), (domain-suffix, CLOUDCODE-PA.GOOGLEAPIS.COM)), REJECT-DROP\"\n  - \"and, ((network, udp), (dst-port, 443), (process-name, agy.exe)), reject-drop\"\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,PROXY\n",
    )
    .unwrap();
    crate::preflight::inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
    let rules: Vec<String> = doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let cc_count = rules
        .iter()
        .filter(|r| rule_dedup_key(r) == rule_dedup_key(AGY_QUIC_REJECT_RULES[0]))
        .count();
    let agy_proc_count = rules
        .iter()
        .filter(|r| {
            rule_dedup_key(r)
                == rule_dedup_key("AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,agy.exe)),REJECT")
        })
        .count();
    assert_eq!(cc_count, 1, "大小写/空格/REJECT-DROP 变体不得导致 cloudcode-pa QUIC 重复注入");
    assert_eq!(agy_proc_count, 1, "大小写/空格/REJECT-DROP 变体不得导致 agy.exe QUIC 重复注入");
}

#[test]
fn rollback_preserves_original_user_agy_quic_rules_and_strips_injected_ones() {
    let orig_user_rule =
        "AND, ((NETWORK, UDP), (DST-PORT, 443), (DOMAIN-SUFFIX, gemini.google.com)), REJECT-DROP";
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&format!(
        "proxies:\n  - name: US-01\n    type: ss\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [US-01]\nrules:\n  - \"{orig_user_rule}\"\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,PROXY\n"
    ))
    .unwrap();
    let captured = extract_agy_quic_rules_from_yaml(Some(&doc));
    assert_eq!(captured, vec![orig_user_rule.to_string()]);

    let baseline = crate::rollback::ClashRulesBaseline {
        original_agy_quic_rules: captured,
        ..Default::default()
    };
    crate::preflight::inject_claude_fixed_into_yaml_value_with_options(&mut doc, true).unwrap();
    let injected_yaml = serde_yaml::to_string(&doc).unwrap();
    let (stripped_yaml, changed) =
        crate::rollback::strip_claude_from_clash_yaml_with_baseline(&injected_yaml, Some(&baseline))
            .unwrap();
    assert!(changed);
    let stripped_doc: serde_yaml::Value = serde_yaml::from_str(&stripped_yaml).unwrap();
    let remaining: Vec<String> = stripped_doc["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let gemini_key = rule_dedup_key(orig_user_rule);
    assert!(
        remaining.iter().any(|r| rule_dedup_key(r) == gemini_key),
        "撤回必须保留基线中记录的用户原生 AGY QUIC 规则"
    );
    for &q in AGY_QUIC_REJECT_RULES {
        if rule_dedup_key(q) == gemini_key {
            continue;
        }
        assert!(
            !remaining.iter().any(|r| rule_dedup_key(r) == rule_dedup_key(q)),
            "撤回后不得残留本工具注入的 AGY QUIC 规则: {q}"
        );
    }
}

#[test]
fn strip_js_comments_handles_regex_literals_and_nested_template_interpolations() {
    // 正则字面量内的引号与转义斜杠绝不得误启字符串或截断注释
    let src_re = "const r1 = /[\"'`]/g; // drop-me\nconst r2 = /https:\\/\\//i; /* block */\nconst keep = \"ok\";\n";
    let stripped_re = strip_js_comments_safe(src_re);
    assert!(stripped_re.contains("/[\"'`]/g;"), "正则字面量被破坏: {stripped_re}");
    assert!(stripped_re.contains("/https:\\/\\//i;"), "转义斜杠正则被破坏: {stripped_re}");
    assert!(stripped_re.contains("\"ok\""), "正则后的字符串被吞: {stripped_re}");
    assert!(!stripped_re.contains("drop-me") && !stripped_re.contains("block"));

    // 模板字符串 `${obj["a"]}` 与嵌套对象大括号不提前闭合模板串
    let src_tpl = "const t = `prefix ${obj[\"a//b\"]} ${{ k: `in//ner` }} tail//keep`; // outer-comment\n";
    let stripped_tpl = strip_js_comments_safe(src_tpl);
    assert!(stripped_tpl.contains("a//b") && stripped_tpl.contains("in//ner") && stripped_tpl.contains("tail//keep"));
    assert!(!stripped_tpl.contains("outer-comment"), "模板串外注释未剥离: {stripped_tpl}");
}

#[test]
fn script_drift_detects_exact_domain_and_match_preceding_quic_with_regex_present() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let anchor = "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",";

    // 脚本头部出现正则字面量 /["']/ 与模板插值 `${obj["a"]}` 时不得干扰正常规则校验
    let with_regex_and_tpl = format!("const qRe = /[\"']/g;\nconst s = `${{obj[\"a\"]}}`;\n{js_src}");
    assert_eq!(detect_agy_quic_script_drift(&with_regex_and_tpl), None);

    // 精确 DOMAIN 放行规则排在 QUIC 禁流之前 -> 必须拦截
    let reversed_exact = js_src.replace(
        anchor,
        &format!("\"DOMAIN,cloudcode-pa.googleapis.com,Claude-Fixed\",\n  {anchor}"),
    );
    let exact_err = detect_agy_quic_script_drift(&reversed_exact)
        .expect("前置精确 DOMAIN 放行规则必须触发顺位倒置告警");
    assert!(exact_err.contains("顺位倒置"), "实际={exact_err}");

    // 顶层 MATCH 兜底规则排在 QUIC 禁流之前 -> 必须拦截
    let reversed_match = js_src.replace(anchor, &format!("\"MATCH,PROXY\",\n  {anchor}"));
    let match_err = detect_agy_quic_script_drift(&reversed_match)
        .expect("前置 MATCH 兜底规则必须触发顺位倒置告警");
    assert!(match_err.contains("MATCH"), "实际={match_err}");
}

#[test]
fn safe_backfill_protects_native_quic_and_skips_tool_injected_block() {
    let native_rule = "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,gemini.google.com)),REJECT";
    let doc_native: serde_yaml::Value = serde_yaml::from_str(&format!(
        "rules:\n  - \"{native_rule}\"\n  - \"MATCH,PROXY\"\n"
    ))
    .unwrap();
    // 旧版 Script.js 虽带 FD Claude Guard 标记但不含 AGY QUIC 注入块 -> 允许补采用户原生规则
    let legacy_script = "// FD Claude Guard legacy\nfunction main(c) { return c; }\n";
    assert_eq!(
        safe_backfill_original_agy_quic_rules(Some(&doc_native), Some(legacy_script)),
        vec![native_rule.to_string()]
    );

    // 新版完整 Script.js 已托管 AGY QUIC -> 拒绝误采
    let new_script = include_str!("../../../clash-scripts/claude-verge-override.js");
    assert!(safe_backfill_original_agy_quic_rules(Some(&doc_native), Some(new_script)).is_empty());

    // YAML 已含全部 14 条工具注入块 -> 拒绝误采
    let all_rules_yaml: String = AGY_QUIC_REJECT_RULES
        .iter()
        .map(|r| format!("  - \"{r}\"\n"))
        .collect();
    let doc_full: serde_yaml::Value =
        serde_yaml::from_str(&format!("rules:\n{all_rules_yaml}")).unwrap();
    assert!(safe_backfill_original_agy_quic_rules(Some(&doc_full), None).is_empty());
}

#[test]
fn strip_js_comments_distinguishes_expr_brace_division_from_block_regex() {
    // 表达式大括号 `}` 后 `/` 为除法，绝不误吞后续规则字符串与注释
    let expr_div = "const x = { a: 1 } / 2; const keep = \"DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed\"; const y = (function(){ return 4; }) / 2; // drop-tail\n";
    let stripped = strip_js_comments_safe(expr_div);
    assert!(stripped.contains("const keep = \"DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed\";"), "表达式 }} 后除法误吞代码: {stripped}");
    assert!(!stripped.contains("drop-tail"), "行尾注释未剥离: {stripped}");
    let lits = extract_js_string_literals(&stripped);
    assert!(lits.iter().any(|(_, s)| s == "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,Claude-Fixed"));

    // 代码块大括号 `}` 后 `/` 仍可正确识别正则字面量（防止正则内引号破坏词法）
    let block_re = "if (ok) { run(); } /[\"']/g.test(s); // drop-re-comment\nconst ok2 = \"yes\";\n";
    let stripped_re = strip_js_comments_safe(block_re);
    assert!(stripped_re.contains("/[\"']/g.test(s);") && stripped_re.contains("\"yes\"") && !stripped_re.contains("drop-re-comment"));
}

#[test]
fn script_drift_detects_preceding_geosite_ruleset_keyword_and_allow_rules() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let anchor = "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",";
    let proc_anchor = "\"AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,agy.exe)),REJECT\",";

    for rule in [
        "GEOSITE,google,PROXY",
        "GEOSITE,tld-!cn,PROXY",
        "RULE-SET,google-ai,PROXY",
        "DOMAIN-KEYWORD,cloudcode,Claude-Fixed",
        "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,googleapis.com)),Claude-Fixed",
        "AND,((DOMAIN-SUFFIX,googleapis.com),(NETWORK,UDP),(DST-PORT,80-443)),PROXY",
        "AND,((DOMAIN-SUFFIX,googleapis.com),(NETWORK,UDP),(DST-PORT,80/443)),PROXY",
        "AND,((DOMAIN-WILDCARD,*.googleapis.com),(NETWORK,UDP)),PROXY",
        "AND,((OR,((DOMAIN-SUFFIX,googleapis.com),(DOMAIN-SUFFIX,example.com)))),PROXY",
        "DOMAIN-WILDCARD,*.googleapis.com,PROXY",
        r"DOMAIN-REGEX,.*googleapis\\.com$,PROXY",
        "OR,((DOMAIN-SUFFIX,cloudcode-pa.googleapis.com),(DOMAIN-SUFFIX,example.com)),PROXY",
        "NOT,((NETWORK,TCP)),PROXY",
    ] {
        let mutated = js_src.replace(anchor, &format!("\"{rule}\",\n  {anchor}"));
        assert!(detect_agy_quic_script_drift(&mutated).is_some(), "前置放行规则未被拦截: {rule}");
    }
    // 前置 AND 进程放行规则拦截（含端口区间）；显式 TCP 或非 443 端口的 AND 不应误报
    let proc_and = js_src.replace(proc_anchor, &format!("\"AND,((NETWORK,UDP),(DST-PORT,80-443),(PROCESS-NAME,agy.exe)),Claude-Fixed\",\n  {proc_anchor}"));
    assert!(detect_agy_quic_script_drift(&proc_and).is_some());
    let tcp_and = js_src.replace(anchor, &format!("\"AND,((NETWORK,TCP),(DOMAIN-SUFFIX,googleapis.com)),Claude-Fixed\",\n  {anchor}"));
    assert_eq!(detect_agy_quic_script_drift(&tcp_and), None);
    let stun_and = js_src.replace(anchor, &format!("\"AND,((NETWORK,UDP),(DST-PORT,3478/5349),(DOMAIN-SUFFIX,googleapis.com)),Claude-Fixed\",\n  {anchor}"));
    assert_eq!(detect_agy_quic_script_drift(&stun_and), None);
}

#[test]
fn r2_p1_9_regex_comma_quantifier_ci_broad_rules_and_template_interp_are_caught() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let anchor = "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",";
    let proc_anchor = "\"AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,agy.exe)),REJECT\",";

    // 1) 正则含 `,REJECT` / `{1,3}` 量词逗号 / 大写字母（大小写不敏感） + 宽泛 NETWORK/DST-PORT/PROCESS/DOMAIN-SET/RULE-SET no-resolve
    for rule in [
        r"DOMAIN-REGEX,cloudcode-pa\\.googleapis\\.com(,REJECT)?,PROXY",
        r"DOMAIN-REGEX,^[a-z-]{1,12}\\.googleapis\\.com$,PROXY",
        r"DOMAIN-REGEX,CLOUDCODE-PA\\.GOOGLEAPIS\\.COM,PROXY",
        "NETWORK,UDP,PROXY",
        "DST-PORT,443,PROXY",
        "DST-PORT,80-443,PROXY",
        "PROCESS,agy.exe,Claude-Fixed",
        "PROCESS-NAME-REGEX,.*agy.*,PROXY",
        r"PROCESS-PATH,C:\\Apps\\agy.exe,PROXY",
        r"PROCESS-PATH-REGEX,.*agy.*,PROXY",
        "DOMAIN-SET,custom-ai,PROXY",
        "RULE-SET,proxy,PROXY,no-resolve",
        "AND,((NETWORK,UDP),(PROCESS,agy.exe)),PROXY",
        "AND,((NETWORK,UDP),(GEOIP,US)),PROXY",
    ] {
        let mutated = js_src.replace(anchor, &format!("\"{rule}\",\n  {anchor}"));
        assert!(
            detect_agy_quic_script_drift(&mutated).is_some(),
            "R2-P1-9 前置放行规则未被拦截: {rule}"
        );
    }

    // 2) 进程型 QUIC 规则前出现 PROCESS 别名或 PROCESS-NAME-REGEX / PROCESS-PATH 必须拦截
    for proc_rule in [
        "PROCESS,agy.exe,Claude-Fixed",
        "AND,((NETWORK,UDP),(PROCESS,agy.exe)),Claude-Fixed",
        "AND,((NETWORK,UDP),(PROCESS-NAME-REGEX,.*agy.*)),Claude-Fixed",
        r"AND,((NETWORK,UDP),(PROCESS-PATH,C:\\agy.exe)),Claude-Fixed",
    ] {
        let mutated = js_src.replace(proc_anchor, &format!("\"{proc_rule}\",\n  {proc_anchor}"));
        assert!(
            detect_agy_quic_script_drift(&mutated).is_some(),
            "R2-P1-9 进程前置放行规则未被拦截: {proc_rule}"
        );
    }

    // 3) 模板字面量 `${...}` 动态拼接 Clash 放行规则必须 Fail-Closed 判定漂移
    for tpl_rule in [
        "`DOMAIN-SUFFIX,cloudcode-pa.${tld},PROXY`",
        "`DOMAIN,${host},PROXY`",
        "`GEOSITE,${group},PROXY`",
        "`RULE-SET,${set},PROXY`",
        "`NETWORK,${proto},PROXY`",
        "`DST-PORT,${port},PROXY`",
        "`PROCESS-NAME,${proc},PROXY`",
        "`AND,((NETWORK,UDP),(DOMAIN-SUFFIX,${d})),PROXY`",
        "`MATCH,${fallback}`",
    ] {
        let mutated = js_src.replace(anchor, &format!("{tpl_rule},\n  {anchor}"));
        assert!(
            detect_agy_quic_script_drift(&mutated).is_some(),
            "R2-P1-9 动态模板插值规则未被拦截: {tpl_rule}"
        );
    }

    // 4) 无害模板字符串与良性前缀规则（TCP / 非 443 / 局域网 / private）绝不误报
    let safe_mutated = js_src.replace(
        anchor,
        &format!(
            "`log: domain ${{name}} ok`,\n  \"NETWORK,TCP,PROXY\",\n  \"DST-PORT,80/8080,PROXY\",\n  \"GEOIP,LAN,DIRECT\",\n  \"GEOIP,CN,DIRECT\",\n  \"RULE-SET,private,DIRECT,no-resolve\",\n  {anchor}"
        ),
    );
    assert_eq!(
        detect_agy_quic_script_drift(&safe_mutated),
        None,
        "无害模板文本与良性前置规则不得触发漂移误报"
    );
}

#[test]
fn p1_c1_rule_dedup_key_and_script_drift_preserve_domain_hyphens() {
    let real_rule =
        "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT";
    let spoofed_rule =
        "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloud-code-pa.googleapis.com)),REJECT";
    assert_ne!(
        rule_dedup_key(real_rule),
        rule_dedup_key(spoofed_rule),
        "域名连字符位置不同必须产生不同去重键，绝不可碰撞合并"
    );
    assert!(
        !is_agy_quic_reject_rule(spoofed_rule),
        "连字符错位的伪造规则不得被误判为受管 AGY QUIC 规则"
    );
    assert_eq!(
        rule_dedup_key(real_rule),
        rule_dedup_key(
            "and, ((network, udp), (dst-port, 443), (domain-suffix, CLOUDCODE-PA.GOOGLEAPIS.COM.)), REJECT-DROP"
        ),
        "大小写/空格/尾点/REJECT-DROP 变体仍应归并为同一去重键"
    );

    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let spoofed_js = js_src.replace(
        "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",",
        "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloud-code-pa.googleapis.com)),REJECT\",",
    );
    assert!(
        detect_agy_quic_script_drift(&spoofed_js).is_some(),
        "脚本中 cloud-code-pa.googleapis.com 不得顶替 cloudcode-pa.googleapis.com 骗过漂移检测"
    );
}

#[test]
fn p1_c2_js_escape_sequences_and_plus_concat_cannot_bypass_drift_detection() {
    let js_src = include_str!("../../../clash-scripts/claude-verge-override.js");
    let anchor = "\"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT\",";

    // 1) \xHH、\uHHHH、\u{H+} 转义绕过均必须被解码并拦截
    for escaped_rule in [
        r#""\x44OMAIN-SUFFIX,cloudcode-pa.googleapis.com,PROXY""#,
        r#""DOMAIN-SUFFIX,\u0067oogleapis.com,PROXY""#,
        r#""DOMAIN-SUFFIX,\u{67}oogleapis.com,PROXY""#,
        r#"'DOMAIN-SUFFIX,\x63loudcode-pa.\u0067oogleapis.com,PROXY'"#,
        r#"`\x44OMAIN-SUFFIX,\u{67}oogleapis.com,PROXY`"#,
    ] {
        let mutated = js_src.replace(anchor, &format!("{escaped_rule},\n  {anchor}"));
        assert!(
            detect_agy_quic_script_drift(&mutated).is_some(),
            "JS 转义绕过规则未被拦截: {escaped_rule}"
        );
    }

    // 2) 相邻字面量 + 拼接（含跨行、注释与混合转义）必须合并后拦截
    for concat_rule in [
        r#""DOMAIN-SUFFIX,google" + "apis.com,PROXY""#,
        "\"DOMAIN-SUFFIX,\" /* obfuscate */ +\n  \"cloudcode-pa.\" + 'googleapis.com,PROXY'",
        r#""\x44OMAIN-SUFFIX," + "\u0067oogle" + "\u{61}pis.com,PROXY""#,
        "`DOMAIN-SUFFIX,` + \"googleapis.com,PROXY\"",
    ] {
        let mutated = js_src.replace(anchor, &format!("{concat_rule},\n  {anchor}"));
        assert!(
            detect_agy_quic_script_drift(&mutated).is_some(),
            "JS 字符串 + 拼接绕过规则未被拦截: {concat_rule}"
        );
    }

    // 3) 非法转义序列（含多字节 UTF-8 紧邻 \x/\u）保守原样保留不 panic，也不影响正常脚本通过校验
    let benign_bad_escape = format!(
        "const raw = \"\\xZZ \\x中 \\u123 \\u中文 \\u{{}} \\u{{110000}} safe\";\n{js_src}"
    );
    assert_eq!(detect_agy_quic_script_drift(&benign_bad_escape), None);
}
}
