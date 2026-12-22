use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_headers(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.unwrap());
        assert!(request.len() < 8192);
    }
    String::from_utf8(request).unwrap()
}

async fn send_response(stream: &mut TcpStream, status: &str, body: &str) {
    stream
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
}

#[test]
fn proxy_addresses_require_a_single_ip_and_port() {
    for (scheme, authority) in [
        ("http", "proxy.invalid:8080"),
        ("socks5", "127.0.0.1"),
        ("http", "127.0.0.1:0"),
        ("http", "127.0.0.1:80/path"),
        ("http", "user@127.0.0.1:80"),
        ("http", "127.0.0.1:80?query"),
        ("http", "0.0.0.0:80"),
        ("http", "224.0.0.1:80"),
        ("https", "127.0.0.1:1080"),
    ] {
        let invalid = format!("{scheme}://{authority}");
        assert_eq!(
            parse_custom_proxy(&invalid),
            Err(Outcome::InvalidAddress),
            "{invalid}"
        );
    }
    assert_eq!(
        parse_custom_proxy("http://127.0.0.1:80")
            .unwrap()
            .port_or_known_default(),
        Some(80)
    );
    let v6 = parse_custom_proxy("socks5://[::1]:1080").unwrap();
    assert_eq!(v6.as_str(), "socks5h://[::1]:1080");
}

#[tokio::test]
async fn http_proxy_connects_by_destination_name_and_has_no_direct_fallback() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let client =
        proxy_client(&parse_custom_proxy(&format!("http://127.0.0.1:{port}")).unwrap()).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let request = read_headers(&mut stream).await;
        assert!(request.starts_with("CONNECT local-test.invalid:443 HTTP/1.1\r\n"));
        send_response(&mut stream, "502 Bad Gateway", "").await;
    });
    let url = format!("https://{}/", "local-test.invalid");
    let (outcome, _) = test_destination(&client, &url, false).await;
    assert_ne!(outcome, Outcome::Ok);
    server.await.unwrap();

    // An explicitly selected but closed proxy must not fall back to a reachable origin.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", origin.local_addr().unwrap());
    let (outcome, _) = test_destination(&client, &url, false).await;
    assert_ne!(outcome, Outcome::Ok);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), origin.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn http_proxy_can_serve_requests_for_unresolvable_destinations() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    let client = proxy_client(&parse_custom_proxy(&address).unwrap()).unwrap();
    let url = format!("http://{}/", "local-test.invalid");
    let expected = format!("HEAD {url} HTTP/1.1\r\n");
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        assert!(read_headers(&mut stream).await.starts_with(&expected));
        send_response(&mut stream, "200 OK", "").await;
    });
    assert_eq!(
        test_destination(&client, &url, false).await,
        (Outcome::Ok, Some(StatusCode::OK))
    );
    server.await.unwrap();
}

#[tokio::test]
async fn socks5_sends_domain_to_proxy_and_success_requires_proxy_response() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("socks5://{}", proxy.local_addr().unwrap());
    let client = proxy_client(&parse_custom_proxy(&address).unwrap()).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 5];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[..4], &[5, 1, 0, 3]);
        let mut hostname = vec![0; request[4] as usize];
        stream.read_exact(&mut hostname).await.unwrap();
        assert_eq!(hostname, b"local-test.invalid");
        assert_eq!(stream.read_u16().await.unwrap(), 80);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        assert!(read_headers(&mut stream)
            .await
            .starts_with("HEAD / HTTP/1.1\r\n"));
        send_response(&mut stream, "200 OK", "").await;
    });
    let url = format!("http://{}/", "local-test.invalid");
    assert_eq!(
        test_destination(&client, &url, false).await,
        (Outcome::Ok, Some(StatusCode::OK))
    );
    server.await.unwrap();
}

#[tokio::test]
async fn controller_validates_auth_and_port_and_reads_only_documented_paths() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let controller_port = listener.local_addr().unwrap().port();
    let proxy_port = if controller_port == 22334 {
        22335
    } else {
        22334
    };
    let secret = format!("fixture-{controller_port}");
    let expected_header = format!("authorization: Bearer {secret}\r\n");
    let server = tokio::spawn(async move {
        for path in [
            "/configs",
            "/configs",
            "/configs",
            "/configs",
            "/configs",
            "/configs",
            "/rules",
            "/connections",
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_headers(&mut stream).await;
            assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            if !request.contains(&expected_header) {
                send_response(&mut stream, "401 Unauthorized", "").await;
                continue;
            }
            let data = match path {
                "/configs" => format!(r#"{{"mode":"rule","port":0,"mixed-port":{proxy_port}}}"#),
                "/rules" => String::from(r#"{"rules":[{"type":"Match","proxy":"REJECT"}]}"#),
                "/connections" => String::from(
                    r#"{"connections":[
                    {"metadata":{"host":"claude.ai"},"chains":["DIRECT","Main"]},
                    {"metadata":{"host":"api.anthropic.com"},"chains":["Selected","Main"]},
                    {"metadata":{"host":"otherclaude.ai"},"chains":["DIRECT"]},
                    {"metadata":{"host":"sub.claude.ai."},"chains":[]}
                ]}"#,
                ),
                _ => unreachable!(),
            };
            send_response(&mut stream, "200 OK", &data).await;
        }
    });

    let mut report = ProxyReport::default();
    assert!(
        flclash_proxy(&mut report, proxy_port, controller_port, "wrong")
            .await
            .is_err()
    );
    assert_eq!(report.checks[0].outcome, Outcome::ControllerAuthFailed);

    let mut report = ProxyReport::default();
    assert!(
        flclash_proxy(&mut report, proxy_port + 2, controller_port, &secret)
            .await
            .is_err()
    );
    assert_eq!(report.checks[0].outcome, Outcome::ProxyPortMismatch);

    let mut report = ProxyReport::default();
    assert!(
        flclash_proxy(&mut report, proxy_port, controller_port, &secret)
            .await
            .is_ok()
    );
    assert_eq!(report.rule_mode, Some(true));
    assert_eq!(report.rule_count, Some(1));
    assert_eq!(report.active_connection_count, Some(4));
    let routes = report.claude_routes.as_ref().unwrap();
    assert_eq!((routes.direct, routes.other, routes.unknown), (1, 1, 1));
    assert!(report
        .checks
        .iter()
        .all(|check| check.outcome == Outcome::Ok));
    let payload = serde_json::to_string(&report).unwrap();
    assert!(!payload.contains(&secret));
    server.await.unwrap();
}

#[tokio::test]
async fn controller_without_auth_is_rejected_before_sending_the_secret() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let controller_port = listener.local_addr().unwrap().port();
    let proxy_port = if controller_port == 22334 {
        22335
    } else {
        22334
    };
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_headers(&mut stream).await;
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        send_response(&mut stream, "200 OK", "{}").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    });
    let mut report = ProxyReport::default();
    let secret = format!("fixture-{controller_port}");
    assert_eq!(
        flclash_proxy(&mut report, proxy_port, controller_port, &secret).await,
        Err(Outcome::ControllerUnprotected),
    );
    server.await.unwrap();
}

#[test]
fn connection_report_accepts_explicit_null_but_rejects_a_missing_field() {
    assert!(serde_json::from_str::<Connections>(r#"{"connections":null}"#).is_ok());
    assert!(serde_json::from_str::<Connections>("{}").is_err());
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "需要以 .tmp 独立配置和 fd-fixture-cvr- 命名管道启动 Clash Verge Rev 随附内核"]
async fn isolated_verge_core_uses_existing_named_pipe_transport() {
    use crate::mihomo::{fetch_configs, fetch_rules_raw, mihomo_request, MihomoEndpoint};

    let pipe = std::env::var("FD_ISOLATED_VERGE_PIPE").expect("set the isolated fixture pipe");
    assert!(pipe.starts_with(r"\\.\pipe\fd-fixture-cvr-"));
    let endpoint = MihomoEndpoint::NamedPipe(pipe);
    let config = fetch_configs(&endpoint)
        .await
        .expect("read fixture configs");
    assert!(config.mode.eq_ignore_ascii_case("rule"));
    let rules = fetch_rules_raw(&endpoint)
        .await
        .expect("read fixture rules");
    assert!(rules
        .iter()
        .any(|rule| rule["payload"] == "claude.ai" && rule["proxy"] == "REJECT"));
    let (status, _) = mihomo_request(&endpoint, "GET", "/connections", None)
        .await
        .expect("read fixture connections");
    assert_eq!(status, 200);
}
