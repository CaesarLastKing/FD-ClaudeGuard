//! 接口接受配置不代表运行态已切换。只重读，不重复提交可能过期的 YAML。
use super::{extract_proxy_group, fetch_proxies_raw, fetch_rules_raw, obs, MihomoEndpoint};
use crate::mihomo::{verify_claude_rules, ProxyGroupInfo};
use std::time::{Duration, Instant};

pub(super) fn script_state(script: Option<&str>, drift: bool) -> &'static str {
    match script {
        None => "unavailable",
        Some(s) if s.trim().is_empty() => "empty",
        Some(_) if drift => "drift",
        Some(_) => "present",
    }
}

/// 缺组时才检查磁盘注册。只输出固定状态，禁止上传订阅 URL、名称及 YAML。
pub(super) fn registration_state(dir: Option<&std::path::Path>) -> &'static str {
    let Some(dir) = dir else { return "unavailable" };
    let raw = match super::v0528_helpers::read_optional_utf8_strict(
        &dir.join("profiles.yaml"),
        "group_registration_read_failed",
        "profiles.yaml",
    ) {
        Ok(Some(raw)) => raw,
        Ok(None) => return "missing_file",
        Err(_) => return "unreadable",
    };
    let doc = match serde_yaml::from_str::<serde_yaml::Value>(raw.trim_start_matches('\u{feff}')) {
        Ok(doc) if doc.is_mapping() => doc,
        _ => {
            obs::fail(
                "group_registration_invalid",
                "parse_error",
                None,
                "profiles.yaml",
                None,
            );
            return "invalid";
        }
    };
    let items = match doc.get("items") {
        None | Some(serde_yaml::Value::Null) => return "missing",
        Some(serde_yaml::Value::Sequence(items)) => items,
        _ => return "invalid",
    };
    match super::v0528_helpers::needs_global_registration(items) {
        Ok(false) => "registered",
        Ok(true) => "missing",
        Err(_) => "conflict",
    }
}

fn is_unsafe_selection(group: &ProxyGroupInfo) -> bool {
    let has_non_reject = group.all.iter().any(|n| {
        !n.eq_ignore_ascii_case("REJECT") && !n.eq_ignore_ascii_case("REJECT-DROP")
    });
    has_non_reject
        && (group.now.trim().is_empty()
            || group.now.eq_ignore_ascii_case("DIRECT")
            || group.now.eq_ignore_ascii_case("REJECT")
            || group.now.eq_ignore_ascii_case("REJECT-DROP")
            || crate::mihomo::is_blocked_node_name(&group.now))
}

async fn read_once(ep: &MihomoEndpoint, check_selection: bool) -> Result<ProxyGroupInfo, (&'static str, &'static str)> {
    let proxies = fetch_proxies_raw(ep).await.map_err(|e| {
        obs::swallow_err("group_read_proxies_failed", &e);
        ("proxies_unavailable", "io_error")
    })?;
    let group = extract_proxy_group(&proxies, "Claude-Fixed")
        .ok_or(("group_missing", "not_ready"))?;
    if !group.group_type.eq_ignore_ascii_case("Selector") {
        return Err(("group_type", "not_ready"));
    }
    if group.all.is_empty() {
        return Err(("group_empty", "not_ready"));
    }
    if check_selection && is_unsafe_selection(&group) {
        return Err(("group_unsafe_selection", "not_ready"));
    }
    let rules = fetch_rules_raw(ep).await.map_err(|e| {
        obs::swallow_err("group_read_rules_failed", &e);
        ("rules_unavailable", "io_error")
    })?;
    if !verify_claude_rules(&rules).0 {
        return Err(("rules_missing", "not_ready"));
    }
    let audit = crate::mihomo::audit_claude_rules(&rules, Some(&proxies), None, false);
    if !audit.core_domains_missing.is_empty() || !audit.core_domains_hijacked.is_empty() {
        return Err(("rules_shadowed_or_missing", "not_ready"));
    }
    Ok(group)
}

async fn verify_readback(ep: &MihomoEndpoint, check_selection: bool) -> Result<ProxyGroupInfo, String> {
    for attempt in 1..=3 {
        let attempt_start = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(2), read_once(ep, check_selection)).await;
        let (stage, reason_code) = match result {
            Ok(Ok(group)) => return Ok(group),
            Ok(Err((stage, code))) => (stage, code),
            Err(_) => ("timeout", "timeout"),
        };
        obs::fail(
            "group_reload_readback",
            reason_code,
            Some(attempt_start.elapsed().as_millis() as u64),
            stage,
            Some(serde_json::json!({"attempt":attempt, "stage":stage, "checkSelection":check_selection})),
        );
        if attempt == 3 {
            return Err(format!(
                "热重载后 Claude-Fixed 策略组或核心规则未通过读回核验（{stage}）"
            ));
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
    }
    unreachable!()
}

/// 切节点前仅核验策略组结构/非空与核心规则生效（避免重载前遗留禁区/DIRECT 选择误杀修复事务）。
pub(super) async fn verify_after_reload(ep: &MihomoEndpoint) -> Result<ProxyGroupInfo, String> {
    verify_readback(ep, false).await
}

/// 切节点后二次读回，确认最终选中的节点非空且不在禁区/DIRECT/REJECT。
pub(super) async fn verify_selection_after_sync(ep: &MihomoEndpoint) -> Result<ProxyGroupInfo, String> {
    verify_readback(ep, true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const GROUP: &str =
        r#"{"proxies":{"Claude-Fixed":{"type":"Selector","now":"safe","all":["safe"]}}}"#;
    const RULES: &str = r#"{"rules":[
        {"type":"DomainSuffix","payload":"anthropic.com","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"anthropic.ai","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"claude.ai","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"claude.com","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"claudeusercontent.com","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"anthropic.org","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"clau.de","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"claude.gg","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"servd-anthropic-website.b-cdn.net","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"withpersona.com","proxy":"Claude-Fixed"},
        {"type":"DomainSuffix","payload":"persona.co","proxy":"Claude-Fixed"}
    ]}"#;
    const ABSENT: &str = r#"{"proxies":{}}"#;

    #[test]
    fn registration_evidence_distinguishes_disk_and_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let read = || registration_state(Some(dir.path()));
        assert_eq!(read(), "missing_file");
        for (yaml, state) in [
            ("items: []", "missing"),
            ("items: [", "invalid"),
            (
                "items: [{uid: Script, type: script, file: private.js}]",
                "conflict",
            ),
            (
                "\u{feff}items: [{uid: Script, type: script, file: Script.js}]",
                "registered",
            ),
        ] {
            std::fs::write(dir.path().join("profiles.yaml"), yaml).unwrap();
            assert_eq!(read(), state);
        }
        let proxies = std::collections::HashMap::new();
        let probe = |rules: Option<&Vec<serde_json::Value>>| {
            super::super::probe_group_and_rules_with_script(
                Some(&proxies),
                rules,
                None,
                None,
                false,
                None,
            )
            .0
        };
        assert!(probe(None).evidence.contains("Rules: unknown"));
        assert!(probe(Some(&vec![])).evidence.contains("Rules: 0"));
    }

    async fn simulate_mode(replies: &[&str], check_selection: bool) -> Result<ProxyGroupInfo, String> {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = MihomoEndpoint::Http(format!("http://{}", server.local_addr().unwrap()));
        let respond = async {
            for body in replies {
                let (mut conn, _) = server.accept().await.unwrap();
                let mut buf = [0; 2048];
                let n = conn.read(&mut buf).await.unwrap();
                let path = if body.contains("rules") {
                    "GET /rules"
                } else {
                    "GET /proxies"
                };
                assert!(buf[..n].starts_with(path.as_bytes()));
                let response=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);
                conn.write_all(response.as_bytes()).await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(9), async {
            let fut = async {
                if check_selection {
                    verify_selection_after_sync(&ep).await
                } else {
                    verify_after_reload(&ep).await
                }
            };
            tokio::join!(fut, respond).0
        })
        .await
        .unwrap()
    }

    async fn simulate(replies: &[&str]) -> Result<ProxyGroupInfo, String> {
        simulate_mode(replies, false).await
    }

    #[tokio::test]
    async fn delayed_group_recovers_without_resubmitting_config() {
        assert_eq!(simulate(&[ABSENT, GROUP, RULES]).await.unwrap().now, "safe");
    }

    #[tokio::test]
    async fn missing_group_or_rules_never_pass_readback() {
        assert!(simulate(&[ABSENT; 3])
            .await
            .err()
            .unwrap()
            .contains("group_missing"));
        let empty = r#"{"rules":[]}"#;
        assert!(simulate(&[GROUP, empty, GROUP, empty, GROUP, empty])
            .await
            .err()
            .unwrap()
            .contains("rules_missing"));
        let shadowed = r#"{"rules":[{"type":"DomainSuffix","payload":"claude.ai","proxy":"DIRECT"},{"type":"DomainSuffix","payload":"anthropic.com","proxy":"Claude-Fixed"},{"type":"DomainSuffix","payload":"claude.ai","proxy":"Claude-Fixed"}]}"#;
        assert!(simulate(&[GROUP, shadowed, GROUP, shadowed, GROUP, shadowed])
            .await
            .err()
            .unwrap()
            .contains("rules_shadowed_or_missing"));
        // 切节点前允许遗留 DIRECT 选择进入同步步骤，避免误杀修复事务；同步后核验必须严格拦截
        let unsafe_group =
            r#"{"proxies":{"Claude-Fixed":{"type":"Selector","now":"DIRECT","all":["safe","DIRECT"]}}}"#;
        assert_eq!(simulate_mode(&[unsafe_group, RULES], false).await.unwrap().now, "DIRECT");
        assert!(simulate_mode(&[unsafe_group; 3], true)
            .await
            .err()
            .unwrap()
            .contains("group_unsafe_selection"));
    }
}
