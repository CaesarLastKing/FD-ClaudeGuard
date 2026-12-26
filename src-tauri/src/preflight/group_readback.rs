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
    let doc = match serde_yaml::from_str::<serde_yaml::Value>(&raw) {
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

async fn read_once(ep: &MihomoEndpoint) -> Result<ProxyGroupInfo, &'static str> {
    let proxies = fetch_proxies_raw(ep).await.map_err(|e| {
        obs::swallow_err("group_read_proxies_failed", &e);
        "proxies_unavailable"
    })?;
    let group = extract_proxy_group(&proxies, "Claude-Fixed").ok_or("group_missing")?;
    if !group.group_type.eq_ignore_ascii_case("Selector") {
        return Err("group_type");
    }
    let rules = fetch_rules_raw(ep).await.map_err(|e| {
        obs::swallow_err("group_read_rules_failed", &e);
        "rules_unavailable"
    })?;
    if !verify_claude_rules(&rules).0 {
        return Err("rules_missing");
    }
    Ok(group)
}

pub(super) async fn verify_after_reload(ep: &MihomoEndpoint) -> Result<ProxyGroupInfo, String> {
    let start = Instant::now();
    for attempt in 1..=3 {
        let result = tokio::time::timeout(Duration::from_secs(2), read_once(ep)).await;
        let stage = match result {
            Ok(Ok(group)) => return Ok(group),
            Ok(Err(stage)) => stage,
            Err(_) => "timeout",
        };
        obs::fail(
            "group_reload_readback",
            if stage == "timeout" {
                "timeout"
            } else {
                "not_ready"
            },
            Some(start.elapsed().as_millis() as u64),
            stage,
            Some(serde_json::json!({"attempt":attempt, "stage":stage})),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const GROUP: &str =
        r#"{"proxies":{"Claude-Fixed":{"type":"Selector","now":"safe","all":["safe"]}}}"#;
    const RULES: &str = r#"{"rules":[{"payload":"anthropic.com","proxy":"Claude-Fixed"},{"payload":"claude.ai","proxy":"Claude-Fixed"}]}"#;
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
                "items: [{uid: Script, type: script, file: Script.js}]",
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

    async fn simulate(replies: &[&str]) -> Result<ProxyGroupInfo, String> {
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
            tokio::join!(verify_after_reload(&ep), respond).0
        })
        .await
        .unwrap()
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
    }
}
