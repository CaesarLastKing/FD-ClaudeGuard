//! Explicit proxy transport and read-only Mihomo diagnostics for alternate providers.

use reqwest::header::{HeaderValue, AUTHORIZATION};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod launch_gate;
pub(crate) use launch_gate::alternate_launch;
#[cfg(windows)]
mod windows_egress;

const MAX_CONTROL_BODY: usize = 4 * 1024 * 1024;
const TARGETS: [(&str, &str); 2] = [
    ("claude.ai", "https://claude.ai/"),
    ("api.anthropic.com", "https://api.anthropic.com/"),
];

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub(crate) enum ProxyProfile {
    FlClash {
        proxy_port: u16,
        controller_port: u16,
        controller_secret: String,
    },
    Custom {
        address: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Ok,
    InvalidAddress,
    InvalidPorts,
    InvalidSecret,
    NotReady,
    Timeout,
    IoError,
    ProxyAuthRequired,
    ControllerAuthFailed,
    ControllerUnprotected,
    HttpError,
    ParseError,
    ProxyPortMismatch,
}

impl Outcome {
    fn code(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::InvalidAddress => "invalid_address",
            Self::InvalidPorts => "invalid_ports",
            Self::InvalidSecret => "invalid_secret",
            Self::NotReady => "not_ready",
            Self::Timeout => "timeout",
            Self::IoError => "io_error",
            Self::ProxyAuthRequired => "proxy_auth_required",
            Self::ControllerAuthFailed => "controller_auth_failed",
            Self::ControllerUnprotected => "controller_unprotected",
            Self::HttpError => "http_error",
            Self::ParseError => "parse_error",
            Self::ProxyPortMismatch => "proxy_port_mismatch",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProbeCheck {
    target: &'static str,
    outcome: Outcome,
    duration_ms: u64,
    http_status: Option<u16>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProxyReport {
    checks: Vec<ProbeCheck>,
    rule_mode: Option<bool>,
    rule_count: Option<usize>,
    active_connection_count: Option<usize>,
    claude_routes: Option<ObservedRoutes>,
}

#[derive(Default, Serialize)]
struct ObservedRoutes {
    direct: usize,
    other: usize,
    unknown: usize,
}

impl ProxyReport {
    fn record(
        &mut self,
        target: &'static str,
        elapsed: Duration,
        outcome: Outcome,
        status: Option<StatusCode>,
    ) {
        let duration_ms = elapsed.as_millis() as u64;
        let http_status = status.map(|code| code.as_u16());
        let evidence = Some(serde_json::json!({ "target": target, "httpStatus": http_status }));
        if outcome == Outcome::Ok {
            crate::logger::log_event(
                "INFO",
                "proxy_profile",
                "proxy_check",
                Some(duration_ms),
                target,
                evidence,
            );
        } else {
            crate::logger::log_failure(
                "proxy_profile",
                "proxy_check",
                outcome.code(),
                Some(duration_ms),
                target,
                evidence,
            );
        }
        self.checks.push(ProbeCheck {
            target,
            outcome,
            duration_ms,
            http_status,
        });
    }
}

fn parse_custom_proxy(raw: &str) -> Result<Url, Outcome> {
    // Parse the authority before URL normalization so an explicit default port is preserved.
    // IP literals let the caller identify the exact endpoint a firewall policy would allow.
    let (scheme, authority) = raw
        .trim()
        .split_once("://")
        .ok_or(Outcome::InvalidAddress)?;
    let scheme = match scheme {
        "http" => "http",
        // SOCKS5h puts the destination hostname in the SOCKS5 request instead of resolving it locally.
        "socks5" | "socks5h" => "socks5h",
        _ => return Err(Outcome::InvalidAddress),
    };
    let endpoint: SocketAddr = authority
        .strip_suffix('/')
        .unwrap_or(authority)
        .parse()
        .map_err(|_| Outcome::InvalidAddress)?;
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
        return Err(Outcome::InvalidAddress);
    }
    Url::parse(&format!("{scheme}://{endpoint}")).map_err(|_| Outcome::InvalidAddress)
}

fn isolated_client() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6))
}

fn request_error(error: &reqwest::Error) -> Outcome {
    if error.is_timeout() {
        Outcome::Timeout
    } else {
        Outcome::IoError
    }
}

fn proxy_client(address: &Url) -> Result<Client, Outcome> {
    let proxy = reqwest::Proxy::all(address.clone()).map_err(|_| Outcome::InvalidAddress)?;
    isolated_client()
        .proxy(proxy)
        .build()
        .map_err(|_| Outcome::NotReady)
}

async fn test_destination(client: &Client, url: &str, api: bool) -> (Outcome, Option<StatusCode>) {
    match client.head(url).send().await {
        Ok(response) => {
            let status = response.status();
            let outcome = match status {
                StatusCode::PROXY_AUTHENTICATION_REQUIRED => Outcome::ProxyAuthRequired,
                StatusCode::UNAUTHORIZED
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                    if api =>
                {
                    Outcome::Ok
                }
                code if code.is_success() || code.is_redirection() => Outcome::Ok,
                _ => Outcome::HttpError,
            };
            (outcome, Some(status))
        }
        Err(error) => (request_error(&error), None),
    }
}

struct Controller {
    client: Client,
    origin: String,
    authorization: HeaderValue,
}

type ControllerError = (Outcome, Option<StatusCode>);

impl Controller {
    fn new(port: u16, secret: &str) -> Result<Self, Outcome> {
        if secret.is_empty() || secret.len() > 1024 || secret.bytes().any(|b| !b.is_ascii_graphic())
        {
            return Err(Outcome::InvalidSecret);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {secret}"))
            .map_err(|_| Outcome::InvalidSecret)?;
        authorization.set_sensitive(true);
        Ok(Self {
            client: isolated_client().build().map_err(|_| Outcome::NotReady)?,
            origin: format!("http://127.0.0.1:{port}"),
            authorization,
        })
    }

    async fn requires_authentication(&self) -> Result<(), ControllerError> {
        let response = self
            .client
            .get(format!("{}/configs", self.origin))
            .send()
            .await
            .map_err(|error| (request_error(&error), None))?;
        let status = response.status();
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Ok(()),
            StatusCode::OK => Err((Outcome::ControllerUnprotected, Some(status))),
            _ => Err((Outcome::HttpError, Some(status))),
        }
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &'static str,
    ) -> Result<T, ControllerError> {
        let mut response = self
            .client
            .get(format!("{}{path}", self.origin))
            .header(AUTHORIZATION, self.authorization.clone())
            .send()
            .await
            .map_err(|error| (request_error(&error), None))?;
        let status = response.status();
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            return Err((Outcome::ControllerAuthFailed, Some(status)));
        }
        if status != StatusCode::OK {
            return Err((Outcome::HttpError, Some(status)));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| (request_error(&error), Some(status)))?
        {
            if body.len() + chunk.len() > MAX_CONTROL_BODY {
                return Err((Outcome::ParseError, Some(status)));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| (Outcome::ParseError, Some(status)))
    }

    async fn check<T: serde::de::DeserializeOwned>(
        &self,
        report: &mut ProxyReport,
        path: &'static str,
        inspect: impl FnOnce(T, &mut ProxyReport) -> Outcome,
    ) -> bool {
        let started = Instant::now();
        let (outcome, status) = match self.get(path).await {
            Ok(payload) => (inspect(payload, report), Some(StatusCode::OK)),
            Err(details) => details,
        };
        report.record(path, started.elapsed(), outcome, status);
        outcome == Outcome::Ok
    }
}

#[derive(Deserialize)]
struct ControllerConfig {
    mode: String,
    port: u16,
    #[serde(rename = "mixed-port")]
    mixed_port: u16,
}

#[derive(Deserialize)]
struct Rules {
    rules: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Connections {
    // Mihomo uses null for an empty list. A response missing the field is invalid.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    connections: Option<Vec<Connection>>,
}

#[derive(Deserialize)]
struct Connection {
    metadata: ConnectionMetadata,
    chains: Vec<String>,
}

#[derive(Deserialize)]
struct ConnectionMetadata {
    host: String,
}

fn is_claude_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    ["claude.ai", "anthropic.com"].iter().any(|domain| {
        host == *domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn observe_claude_routes(connections: &[Connection]) -> ObservedRoutes {
    let mut result = ObservedRoutes::default();
    for connection in connections
        .iter()
        .filter(|conn| is_claude_host(&conn.metadata.host))
    {
        // Mihomo places the selected outbound first and its parent groups after it.
        match connection.chains.first().map(|name| name.trim()) {
            Some(name) if name.eq_ignore_ascii_case("DIRECT") => result.direct += 1,
            Some(name) if !name.is_empty() => result.other += 1,
            _ => result.unknown += 1,
        }
    }
    result
}

async fn flclash_proxy(
    report: &mut ProxyReport,
    proxy_port: u16,
    controller_port: u16,
    secret: &str,
) -> Result<Url, Outcome> {
    if proxy_port == 0 || controller_port == 0 || proxy_port == controller_port {
        return Err(Outcome::InvalidPorts);
    }
    let controller = Controller::new(controller_port, secret)?;
    let started = Instant::now();
    if let Err((outcome, status)) = controller.requires_authentication().await {
        report.record("/configs", started.elapsed(), outcome, status);
        return Err(outcome);
    }
    let config_ok = controller
        .check(report, "/configs", |config: ControllerConfig, report| {
            report.rule_mode = Some(config.mode.eq_ignore_ascii_case("rule"));
            if proxy_port == config.port || proxy_port == config.mixed_port {
                Outcome::Ok
            } else {
                Outcome::ProxyPortMismatch
            }
        })
        .await;
    if !config_ok {
        // Do not send a proxy request to a port the controller did not confirm.
        return Err(Outcome::NotReady);
    }
    controller
        .check(report, "/rules", |payload: Rules, report| {
            report.rule_count = Some(payload.rules.len());
            Outcome::Ok
        })
        .await;
    controller
        .check(report, "/connections", |payload: Connections, report| {
            let connections = payload.connections.unwrap_or_default();
            report.active_connection_count = Some(connections.len());
            report.claude_routes = Some(observe_claude_routes(&connections));
            Outcome::Ok
        })
        .await;
    parse_custom_proxy(&format!("http://127.0.0.1:{proxy_port}"))
}

pub(crate) async fn inspect(profile: ProxyProfile) -> ProxyReport {
    let mut report = ProxyReport::default();
    let started = Instant::now();
    let address = match profile {
        ProxyProfile::FlClash {
            proxy_port,
            controller_port,
            controller_secret,
        } => flclash_proxy(&mut report, proxy_port, controller_port, &controller_secret).await,
        ProxyProfile::Custom { address } => parse_custom_proxy(&address),
    };
    let client = match address.and_then(|address| proxy_client(&address)) {
        Ok(client) => client,
        Err(outcome) => {
            if report.checks.is_empty() {
                report.record("proxy", started.elapsed(), outcome, None);
            }
            return report;
        }
    };
    let results = tokio::join!(
        timed_destination(&client, TARGETS[0].1, false),
        timed_destination(&client, TARGETS[1].1, true),
    );
    for ((target, _), (elapsed, (outcome, status))) in
        TARGETS.into_iter().zip([results.0, results.1])
    {
        report.record(target, elapsed, outcome, status);
    }
    report
}

async fn timed_destination(
    client: &Client,
    url: &str,
    api: bool,
) -> (Duration, (Outcome, Option<StatusCode>)) {
    let started = Instant::now();
    let outcome = test_destination(client, url, api).await;
    (started.elapsed(), outcome)
}

#[cfg(test)]
mod tests;
