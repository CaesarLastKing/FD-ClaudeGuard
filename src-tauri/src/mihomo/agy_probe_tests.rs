#[cfg(test)]
mod cases {
    use super::super::*;

#[test]
fn google_redirect_detector_catches_hk_and_cn_only() {
    assert!(is_google_cn_or_hk_redirect("https://www.google.com.hk/?gfe_rd=cr"));
    assert!(is_google_cn_or_hk_redirect("https://www.google.com/ncr?hkredirect=1"));
    assert!(is_google_cn_or_hk_redirect("https://www.google.cn/"));
    assert!(!is_google_cn_or_hk_redirect("https://www.google.com/"));
    assert!(!is_google_cn_or_hk_redirect(""));
    assert_eq!(
        parse_google_gl_country(r#"{"INNERTUBE_CONTEXT_GL":"US","GL":"US"}"#).as_deref(),
        Some("US")
    );
    assert_eq!(parse_google_gl_country(r#"{"GL":"HK"}"#).as_deref(), Some("HK"));
    assert_eq!(parse_google_gl_country(r#"{"GL":"us"}"#), None);
    assert_eq!(parse_google_gl_country(r#"{"GL":"USA"}"#), None);
}

#[test]
fn youtube_gl_consent_cn_redirect_and_short_key_guard_work() {
    // 欧洲 GDPR consent.youtube.com / consent.google.com 重定向提取合法 gl
    assert_eq!(
        extract_consent_redirect_gl_country(
            "https://consent.youtube.com/m?continue=https%3A%2F%2Fwww.youtube.com%2Fpremium&gl=DE&hl=en"
        )
        .as_deref(),
        Some("DE")
    );
    assert_eq!(
        extract_consent_redirect_gl_country("https://consent.google.com/ml?gl=fr").as_deref(),
        Some("FR")
    );
    assert_eq!(
        extract_consent_redirect_gl_country("https://consent.youtube.com/m?gl=ZZ"),
        None
    );
    assert_eq!(
        extract_consent_redirect_gl_country("https://evil.example/m?gl=DE"),
        None
    );
    // google.cn 返回 CN，google.com.hk 返回 HK，consent 返回 DE
    assert_eq!(
        classify_youtube_redirect_gl_country("https://www.google.cn/").as_deref(),
        Some("CN")
    );
    assert_eq!(
        classify_youtube_redirect_gl_country("https://www.google.com.hk/?gfe_rd=cr").as_deref(),
        Some("HK")
    );
    assert_eq!(
        classify_youtube_redirect_gl_country("https://consent.youtube.com/m?gl=DE").as_deref(),
        Some("DE")
    );
    // 国家码白名单过滤非 ISO/保留/伪码，放行真实国家/地区
    for invalid in ["ZZ", "EU", "UN", "OK", "GL", "XX", "AA", "XA", "XB", "XK", "us", "USA", ""] {
        assert!(!is_valid_gl_country_code(invalid), "伪码 {invalid:?} 必须被过滤");
    }
    for valid in ["US", "SG", "JP", "GB", "DE", "HK", "CN", "TW", "MO"] {
        assert!(is_valid_gl_country_code(valid), "合法国家码 {valid:?} 必须放行");
    }
    // 前部无关短键 "GL":"OK" / "GL":"JP" 绝不短路流式长键匹配，完整回退时优先取后部 INNERTUBE_CONTEXT_GL
    let html_with_prefix_noise = r#"{"GL":"OK","meta":"abc"} ... {"INNERTUBE_CONTEXT_GL":"US"}"#;
    assert_eq!(parse_google_gl_country_long(html_with_prefix_noise).as_deref(), Some("US"));
    assert_eq!(parse_google_gl_country(html_with_prefix_noise).as_deref(), Some("US"));
    let html_with_valid_short_before_long = r#"{"GL":"JP"} ... {"INNERTUBE_CONTEXT_GL":"US"}"#;
    assert_eq!(parse_google_gl_country_long(html_with_valid_short_before_long).as_deref(), Some("US"));
    assert_eq!(parse_google_gl_country(html_with_valid_short_before_long).as_deref(), Some("US"));
    // 仅有非法短键时绝不误判，后续若跟合法短键则跳过非法值命中合法值；HTML 内无关裸短键/转义串/注释注入必须拒绝
    assert_eq!(parse_google_gl_country(r#"{"GL":"OK","GL":"ZZ"}"#), None);
    assert_eq!(parse_google_gl_country(r#"{"GL":"OK","GL":"SG"}"#).as_deref(), Some("SG"));
    assert_eq!(parse_google_gl_country(r#"<html><script>var x={"GL":"JP"};</script></html>"#), None);
    assert_eq!(parse_google_gl_country(r#"{"msg":"foo\"GL\":\"US\""}"#), None);
    assert_eq!(
        parse_google_gl_country_long(r#"<!-- "INNERTUBE_CONTEXT_GL":"US" -->"#),
        None
    );
    assert_eq!(
        parse_google_gl_country(
            r#"<!-- "INNERTUBE_CONTEXT_GL":"US" --><script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"HK"});</script>"#
        )
        .as_deref(),
        Some("HK")
    );
    assert_eq!(
        parse_google_gl_country(r#"<html><script>ytcfg.set({"HL":"en","GL":"DE"});</script></html>"#).as_deref(),
        Some("DE")
    );
    // R2-P1-3：真正的 4 重及以上百分比编码（3 轮解码后仍未收敛，即使已不含 %25）必须 Fail-Closed 返回 None，绝不假绿
    for quad_encoded in [
        "https://aistudio.google.com/%25252575navailable",
        "https://accounts.google.com/ServiceLogin?continue=https%2525253A%2525252F%2525252Fai.google.dev%2525252Funavailable",
        "https://accounts.google.com/ServiceLogin?continue=https%252525253A%252525252F%252525252Fai.google.dev%252525252Funavailable",
    ] {
        assert_eq!(percent_decode_url_bounded(quad_encoded), None, "4重编码 {quad_encoded} 必须 Fail-Closed");
        assert_eq!(classify_aistudio_status(302, quad_encoded), None);
        assert_eq!(classify_cloudcode_status(302, quad_encoded), None);
        assert_eq!(region_block_redirect_target(quad_encoded), None);
        let (api_sig, unconverged) = classify_api_redirect_for_combine(302, quad_encoded);
        assert!(unconverged, "api 3xx 未收敛多编码必须上报告警标志");
        let api_ref = api_sig.as_ref().map(|(st, u, b)| (*st, u.as_str(), b.as_str()));
        assert_eq!(
            combine_agy_probe_signals(false, Some(false), api_ref, Some(false)),
            ("unknown", "AGY 待测"),
            "api 3xx 命中未收敛多编码时融合层绝不得因其他路通过而误放行"
        );
    }
    // 合法 3 重编码在 3 轮内收敛为明文，必须正常解码并命中限区拦截
    let triple_encoded = "https://accounts.google.com/ServiceLogin?continue=https%25253A%25252F%25252Fai.google.dev%25252Funavailable";
    assert!(percent_decode_url_bounded(triple_encoded).is_some());
    assert_eq!(classify_aistudio_status(302, triple_encoded), Some(true));
}

#[test]
fn combine_agy_signals_handles_ok_restricted_cn_redirect_and_transport_timeout() {
    let api_ok = Some((
        400u16,
        "https://generativelanguage.googleapis.com/v1beta/models",
        r#"{"error":{"code":400,"status":"INVALID_ARGUMENT","details":[{"reason":"API_KEY_INVALID"}]}}"#,
    ));
    // 正常美区节点：AI Studio 放行、API 返回 API_KEY_INVALID 且 cloudcode 非 403/451（302 -> false）
    assert_eq!(
        combine_agy_probe_signals(false, Some(false), api_ok, Some(false)),
        ("ok", "AGY 连通")
    );
    // 送中重定向优先级最高
    assert_eq!(
        combine_agy_probe_signals(true, Some(false), api_ok, Some(false)),
        ("cn_redirect", "AGY 限区")
    );
    // 即使 API 因假 key 提前短路返回 API_KEY_INVALID，只要 AI Studio 明确限区必须一票否决
    assert_eq!(
        combine_agy_probe_signals(false, Some(true), api_ok, Some(false)),
        ("restricted", "AGY 限区")
    );
    // API 通过但 cloudcode 明确 403/451 仍判限区
    assert_eq!(
        combine_agy_probe_signals(false, None, api_ok, Some(true)),
        ("restricted", "AGY 限区")
    );
    // API 传输超时但 AI Studio 或 cloudcode 明确放行仍可确认连通（非绿勾）
    assert_eq!(
        combine_agy_probe_signals(false, None, None, Some(false)),
        ("ok", "AGY 连通")
    );
    assert_eq!(
        combine_agy_probe_signals(false, Some(false), None, None),
        ("ok", "AGY 连通")
    );
    // 全部传输超时才归 unknown / AGY 待测
    assert_eq!(
        combine_agy_probe_signals(false, None, None, None),
        ("unknown", "AGY 待测")
    );
}

#[test]
fn aistudio_region_probe_and_blocked_country_guard_prevent_false_checkmarks() {
    // AI Studio 明确跳限区页 → Some(true)
    assert_eq!(
        classify_aistudio_status(302, "https://ai.google.dev/available_regions"),
        Some(true)
    );
    assert_eq!(
        classify_aistudio_status(302, "https://aistudio.google.com/unavailable"),
        Some(true)
    );
    assert_eq!(classify_aistudio_status(403, ""), Some(true));
    // AI Studio 正常放行至 welcome / 登录页 → Some(false)
    assert_eq!(
        classify_aistudio_status(302, "https://aistudio.google.com/welcome"),
        Some(false)
    );
    assert_eq!(
        classify_aistudio_status(302, "https://accounts.google.com/ServiceLogin"),
        Some(false)
    );
    // 伪造跳转域 → None（绝不假绿）
    assert_eq!(
        classify_aistudio_status(302, "https://aistudio.google.com.evil.example/welcome"),
        None
    );
    // 相对路径兼容与空 Location / 协议相对欺骗防护
    assert_eq!(classify_aistudio_status(302, "/welcome"), Some(false));
    assert_eq!(classify_aistudio_status(302, "/app/prompts/new_chat"), Some(false));
    assert_eq!(classify_aistudio_status(302, "/unavailable"), Some(true));
    assert_eq!(classify_aistudio_status(302, "/available%5Fregions"), Some(true));
    assert_eq!(
        classify_aistudio_status(
            302,
            "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Faistudio.google.com%2Funavailable"
        ),
        Some(true)
    );
    assert_eq!(classify_aistudio_status(302, ""), None);
    assert_eq!(classify_aistudio_status(302, "//evil.example/welcome"), None);
    // 禁区落地国（HK / CN / RU）强制收敛为 AGY 限区；合规 US 保持原状态
    assert_eq!(
        apply_country_restriction_to_agy("HK", "ok".into(), "AGY ✓".into()),
        ("restricted".into(), "AGY 限区".into())
    );
    assert_eq!(
        apply_country_restriction_to_agy("CN", "ok".into(), "AGY ✓".into()),
        ("restricted".into(), "AGY 限区".into())
    );
    assert_eq!(
        apply_country_restriction_to_agy("US", "ok".into(), "AGY ✓".into()),
        ("ok".into(), "AGY ✓".into())
    );
}

#[test]
fn redirect_to_region_block_page_is_restricted_and_other_3xx_is_inconclusive() {
    // 跳往送中/限区页：必须保留跳转目标交给分类器判限区，绝不因 302 落入 200..400 误判 AGY ✓
    let hk = region_block_redirect_target("https://www.google.com.hk/url?hkredirect=1");
    assert_eq!(
        combine_agy_probe_signals(false, None, hk.as_deref().map(|u| (302u16, u, "")), Some(false)),
        ("cn_redirect", "AGY 限区")
    );
    let unavailable = region_block_redirect_target("https://ai.google.dev/unavailable");
    assert!(unavailable.is_some());
    assert_eq!(
        combine_agy_probe_signals(
            false,
            None,
            unavailable.as_deref().map(|u| (302u16, u, "")),
            None
        ),
        ("cn_redirect", "AGY 限区")
    );
    // 普通登录页跳转与空 Location：本路无结论，仅凭 cloudcode 无结论时退回待测而非假绿
    assert_eq!(region_block_redirect_target("https://accounts.google.com/ServiceLogin"), None);
    assert_eq!(region_block_redirect_target(""), None);
    assert_eq!(combine_agy_probe_signals(false, None, None, None), ("unknown", "AGY 待测"));
}

#[test]
fn needs_agy_backfill_triggers_only_when_agy_pending_on_usable_node() {
    assert!(needs_agy_backfill("ok", "unknown"));
    assert!(needs_agy_backfill("cf_challenge", "unknown"));
    assert!(!needs_agy_backfill("ok", "ok"));
    assert!(!needs_agy_backfill("ok", "restricted"));
    assert!(!needs_agy_backfill("blocked", "unknown"));
    assert!(!needs_agy_backfill("unknown", "unknown"));
}

#[test]
fn classify_cloudcode_status_prevents_false_green_on_5xx_429_and_unknown_3xx() {
    // 5xx、429 及其他未明确状态必须返回 None（无结论），不得在 API 路超时时假绿为 AGY ✓
    for status in [500u16, 502, 503, 504, 429, 404, 400] {
        assert_eq!(
            classify_cloudcode_status(status, ""),
            None,
            "status={status} 不得被判成可达或限区"
        );
        assert_eq!(
            combine_agy_probe_signals(false, None, None, classify_cloudcode_status(status, "")),
            ("unknown", "AGY 待测")
        );
    }
    // 403 / 451 与跳往限区页/送中页 → Some(true)
    assert_eq!(classify_cloudcode_status(403, ""), Some(true));
    assert_eq!(classify_cloudcode_status(451, ""), Some(true));
    assert_eq!(
        classify_cloudcode_status(302, "https://ai.google.dev/unavailable"),
        Some(true)
    );
    assert_eq!(
        classify_cloudcode_status(302, "https://www.google.com.hk/?hkredirect=1"),
        Some(true)
    );
    // 经 URL 百分比编码（含双重编码）包裹在 Google 登录页 continue 参数中的限区页 → 必须拦截为 Some(true)
    for encoded_restricted in [
        "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fai.google.dev%2Funavailable",
        "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fai.google.dev%2Favailable_regions",
        "https://accounts.youtube.com/ServiceLogin?continue=https%3A%2F%2Faistudio.google.com%2Funsupported",
        "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fwww.google.com.hk%2F",
        "https://accounts.google.com/ServiceLogin?continue=https%253A%252F%252Fai.google.dev%252Funavailable",
        "https://accounts.google.com/ServiceLogin?continue=https%253A%252F%252Fai.google.dev%252Favailable%255Fregions",
    ] {
        assert_eq!(
            classify_cloudcode_status(302, encoded_restricted),
            Some(true),
            "编码限区跳转 Location={encoded_restricted:?} 必须拦截为限区"
        );
        assert!(
            region_block_redirect_target(encoded_restricted).is_some(),
            "region_block_redirect_target 应与 cloudcode 保持同级解码拦截：{encoded_restricted:?}"
        );
    }
    // 双重编码限区跳转经 region_block_redirect_target 传入 combine_agy_probe_signals 也绝不假绿
    let double_encoded =
        "https://accounts.google.com/ServiceLogin?continue=https%253A%252F%252Fai.google.dev%252Funavailable";
    let double_target = region_block_redirect_target(double_encoded);
    assert!(double_target.is_some());
    assert_eq!(
        combine_agy_probe_signals(
            false,
            None,
            double_target.as_deref().map(|u| (302u16, u, "")),
            None,
        ),
        ("cn_redirect", "AGY 限区")
    );
    // 收紧 unsupported 边界：避免误杀 unsupported-browser，同时精准拦截地区限制路径/参数
    assert_eq!(
        classify_aistudio_status(302, "https://aistudio.google.com/unsupported-browser"),
        Some(false)
    );
    assert_eq!(
        region_block_redirect_target("https://aistudio.google.com/unsupported-browser"),
        None
    );
    for restricted_unsupported in [
        "https://aistudio.google.com/unsupported",
        "https://aistudio.google.com/unsupported?hl=en",
        "https://aistudio.google.com/error?reason=unsupported_country",
        "https://aistudio.google.com/error?reason=unsupported_region",
        "https://aistudio.google.com/error?reason=location_unsupported",
    ] {
        assert_eq!(classify_aistudio_status(302, restricted_unsupported), Some(true));
        assert!(region_block_redirect_target(restricted_unsupported).is_some());
    }
    // 2xx 与跳往 Google 登录页 → Some(false)（保持 API 超时但 cloudcode 302 登录页仍判通过）
    assert_eq!(classify_cloudcode_status(200, ""), Some(false));
    assert_eq!(
        classify_cloudcode_status(302, "https://accounts.google.com/ServiceLogin?continue=..."),
        Some(false)
    );
    assert_eq!(
        combine_agy_probe_signals(
            false,
            None,
            None,
            classify_cloudcode_status(302, "https://accounts.google.com/ServiceLogin"),
        ),
        ("ok", "AGY 连通")
    );
    // 空 Location、门户劫持或伪造子域/查询参数/明文 HTTP 欺骗的 302 → 一律返回 None（绝不假绿）
    for spoof in [
        "",
        "https://captive.portal.local/",
        "https://captive.portal.local/auth?next=https://accounts.google.com/ServiceLogin",
        "https://accounts.google.com.evil.example/login",
        "https://proxy.blocked.example/ServiceLogin",
        "http://accounts.google.com/ServiceLogin",
        "/ServiceLogin",
    ] {
        assert_eq!(
            classify_cloudcode_status(302, spoof),
            None,
            "欺骗 Location={spoof:?} 绝不得判为可达"
        );
        assert_eq!(
            combine_agy_probe_signals(false, None, None, classify_cloudcode_status(302, spoof)),
            ("unknown", "AGY 待测")
        );
    }
}

#[tokio::test]
#[ignore = "真机只读 AGY 探针验收：经本机代理 127.0.0.1:7890 实测当前节点返回 AGY ✓（绝不长时间卡 AGY 待测）"]
async fn live_host_probe_agy_via_local_proxy_returns_conclusive_result() {
    let t0 = std::time::Instant::now();
    let (st, lbl) = probe_agy_via_proxy("http://127.0.0.1:7890").await;
    println!("LIVE AGY PROBE: status={st} label={lbl} elapsed={}ms", t0.elapsed().as_millis());
    assert_ne!(st, "unknown", "真机正常代理下 AGY 探针不应超时退回 AGY 待测");
}
}
