//! Native Chat transport. Only the desktop chooses endpoints and credentials.
pub mod catalog;
mod usage;
use super::{
    Profile, Turn,
    tools::{ChatTurn, ToolCallRequest, ToolSpec, format_tools_for},
};
use crate::{
    Project,
    core::{
        http_service::HttpService,
        network_config::{ProjectDns, prefer_address},
        upstream_proxy::{UpstreamProxy, select_first},
    },
    proxy::local_listener::connect_https_tunnel,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls_platform_verifier::BuilderVerifierExt;
use serde_json::{Value, json};
use std::{net::IpAddr, sync::{Arc, OnceLock}, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, crypto::aws_lc_rs, pki_types::ServerName},
};
use url::Url;
pub use usage::Usage;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    #[default]
    Chat,
    Messages,
    Responses,
}

impl Format {
    fn extract(self, doc: &Value) -> Result<Reply> {
        const INVALID: &str = "Expected a bounded text or tool response.";
        let mut output = String::new();
        let mut append = |part: &Value| -> Result<()> {
            let text = part.as_str().ok_or(INVALID)?;
            if output.len().saturating_add(text.len()) > 262144 {
                return Err(INVALID);
            }
            output.push_str(text);
            Ok(())
        };
        let mut calls = Vec::new();
        match self {
            Self::Chat => {
                let msg = &doc["choices"][0]["message"];
                if let Some(arr) = msg["tool_calls"].as_array() {
                    for (idx, tc) in arr.iter().enumerate() {
                        let id = fallback_call_id(tc["id"].as_str().unwrap_or_default(), idx);
                        let name = tc["function"]["name"].as_str().ok_or(INVALID)?.to_owned();
                        let arguments = parse_tool_arguments(&tc["function"]["arguments"]);
                        calls.push(ToolCallRequest {
                            id,
                            name,
                            arguments,
                        });
                    }
                }
                if !msg["content"].is_null() {
                    append(&msg["content"])?;
                } else if calls.is_empty() {
                    return Err(INVALID);
                }
            }
            Self::Messages => {
                for (idx, part) in doc["content"].as_array().ok_or(INVALID)?.iter().enumerate() {
                    if part["type"] == "text" {
                        append(&part["text"])?;
                    } else if part["type"] == "tool_use" {
                        let raw_id = part["id"].as_str().unwrap_or_default().trim();
                        let id = if raw_id.is_empty() {
                            format!("toolu_{}", idx + 1)
                        } else {
                            raw_id.to_owned()
                        };
                        let name = part["name"].as_str().ok_or(INVALID)?.to_owned();
                        let arguments = ensure_object_arguments(&part["input"]);
                        calls.push(ToolCallRequest {
                            id,
                            name,
                            arguments,
                        });
                    }
                }
            }
            Self::Responses => {
                if doc["status"] != "completed" {
                    return Err("Provider response did not complete.");
                }
                for (idx, item) in doc["output"].as_array().ok_or(INVALID)?.iter().enumerate() {
                    if item["type"] == "function_call" {
                        let id = fallback_call_id(
                            item["call_id"]
                                .as_str()
                                .or_else(|| item["id"].as_str())
                                .unwrap_or_default(),
                            idx,
                        );
                        let name = item["name"].as_str().ok_or(INVALID)?.to_owned();
                        let arguments = parse_tool_arguments(&item["arguments"]);
                        calls.push(ToolCallRequest {
                            id,
                            name,
                            arguments,
                        });
                        continue;
                    }
                    if item["type"] != "message" || item["role"] != "assistant" {
                        continue;
                    }
                    for part in item["content"].as_array().ok_or(INVALID)? {
                        if part["type"] == "output_text" {
                            append(&part["text"])?;
                        }
                    }
                }
            }
        }
        if !calls.is_empty() {
            return Ok(Reply::ToolCalls {
                text: output,
                calls,
            });
        }
        if output.trim().is_empty() {
            return Err(INVALID);
        }
        Ok(Reply::Text(output))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Text(String),
    ToolCalls {
        text: String,
        calls: Vec<ToolCallRequest>,
    },
    Status(u16),
}

/// Live stream events from a provider: visible reply text and hidden
/// reasoning ("thinking") deltas, kept separate so the UI can render each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamDelta {
    Text(String),
    Thinking(String),
}

/// Provider refused the request because the account hit its rate limit
/// (per-minute, per-5-hour or weekly windows). Retried with backoff.
pub const RATE_LIMITED: &str = "Provider rate limit reached. Try again later.";
/// Provider returned a transient server overload/gateway error (502/503/504/529).
pub const TRANSIENT_ERROR: &str = "Provider temporarily unavailable. Try again later.";
/// Timeout for establishing TCP/TLS and receiving initial HTTP response headers.
const CONNECT_HEADERS_TIMEOUT: Duration = Duration::from_secs(90);
/// Idle timeout between consecutive SSE frames during streaming replies.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout for reading a non-streaming response body.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(180);
/// Backoff schedule (seconds) between rate-limit retry attempts.
pub const RATE_LIMIT_DELAYS: &[u64] = &[5, 15, 45];
/// Upper bound accepted for `max_output_tokens` across modern long-output models.
pub const MAX_OUTPUT_TOKENS: u32 = 1_048_576;
/// Minimum interval between consecutive requests to the same provider endpoint.
pub const REQUEST_PACING: Duration = Duration::from_millis(250);

async fn pace_request(key: &str, min_gap: Duration) {
    if min_gap.is_zero() {
        return;
    }
    static SLOTS: std::sync::LazyLock<
        tokio::sync::Mutex<std::collections::HashMap<String, tokio::time::Instant>>,
    > = std::sync::LazyLock::new(|| {
        tokio::sync::Mutex::new(std::collections::HashMap::new())
    });
    let wait_until = {
        let mut slots = SLOTS.lock().await;
        let now = tokio::time::Instant::now();
        let next = slots
            .get(key)
            .copied()
            .map_or(now, |prev| (prev + min_gap).max(now));
        slots.insert(key.to_owned(), next);
        next
    };
    let now = tokio::time::Instant::now();
    if wait_until > now {
        tokio::time::sleep_until(wait_until).await;
    }
}

pub fn backoff_secs(attempt: usize) -> u64 {
    RATE_LIMIT_DELAYS
        .get(attempt.saturating_sub(1))
        .copied()
        .unwrap_or(*RATE_LIMIT_DELAYS.last().unwrap_or(&5))
}

#[derive(Clone)]
pub struct Call {
    pub method: &'static str,
    pub url: Url,
    body: String,
    format: Option<Format>,
    key: Zeroizing<String>,
    route: ApiRoute,
}

#[cfg(test)]
impl Call {
    pub(crate) fn body_for_test(&self) -> &str {
        &self.body
    }
}

#[derive(Clone, Default)]
struct ApiRoute {
    proxy: Option<UpstreamProxy>,
    address: Option<IpAddr>,
    preference: String,
}

impl ApiRoute {
    async fn connect(&self, host: &str, port: u16) -> Result<TcpStream> {
        const UNREACHABLE: &str = "Cannot connect to the approved service.";
        let destination = self
            .address
            .map_or_else(|| host.to_owned(), |ip| ip.to_string());
        if let Some(proxy) = &self.proxy {
            // The tunnel contains only the target address. The API request is
            // constructed after TLS verification against the original name.
            let service = HttpService::new(destination, port, true);
            return connect_https_tunnel(proxy, &service)
                .await
                .map_err(|_| "Could not establish the configured upstream tunnel.");
        }
        if self.address.is_some() || self.preference.is_empty() {
            return TcpStream::connect((destination.as_str(), port))
                .await
                .map_err(|_| UNREACHABLE);
        }
        let mut addresses: Vec<_> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| UNREACHABLE)?
            .collect();
        let ips: Vec<_> = addresses.iter().map(|a| a.ip()).collect();
        if let Some(preferred) = prefer_address(&ips, &self.preference) {
            addresses.sort_by_key(|address| address.is_ipv4() != preferred.is_ipv4());
        }
        TcpStream::connect(addresses.as_slice())
            .await
            .map_err(|_| UNREACHABLE)
    }
}

fn endpoint(raw: &str) -> Result<Url> {
    const INVALID: &str = "Use a complete HTTPS URL without credentials, query or fragment. Plain HTTP is limited to 127.0.0.1 or [::1].";
    if raw.len() > 1024
        || !raw.is_ascii()
        || raw.bytes().any(|b| b <= 32 || b == 127)
        || raw.contains(['\\', '@', '%', '#', '?'])
    {
        return Err(INVALID);
    }
    let url = Url::parse(raw).map_err(|_| INVALID)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.host().is_none()
        || url.port_or_known_default().is_none_or(|port| port == 0)
        || !(url.scheme() == "https"
            || (url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))))
        || (url.as_str() != raw && url.as_str() != format!("{raw}/"))
    {
        return Err(INVALID);
    }
    Ok(url)
}

impl Call {
    pub fn check(raw: &str) -> Result<Self> {
        Ok(Self {
            method: "GET",
            url: endpoint(raw)?,
            body: String::new(),
            format: None,
            key: Default::default(),
            route: ApiRoute::default(),
        })
    }

    pub fn repeater(project: &Project, index: usize) -> Result<Self> {
        const INVALID: &str = "Choose a plain local GET or HEAD draft with an explicit loopback port, Host header, no query and no body.";
        let raw = project
            .drafts
            .get(index)
            .filter(|s| s.len() <= super::context::LOCAL_DRAFT_LIMIT)
            .ok_or(INVALID)?;
        let info = project.draft_info.get(index);
        if info.is_some_and(|i| i.websocket) {
            return Err(INVALID);
        }
        let mut lines = raw.lines();
        let mut parts = lines.next().ok_or(INVALID)?.split(' ');
        let method = match parts.next() {
            Some("GET") => "GET",
            Some("HEAD") => "HEAD",
            _ => return Err(INVALID),
        };
        let path = parts
            .next()
            .filter(|p| p.starts_with('/') && !p.starts_with("//"))
            .ok_or(INVALID)?;
        if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) || parts.next().is_some() {
            return Err(INVALID);
        }
        let mut host = None;
        for line in lines.by_ref() {
            if line.is_empty() {
                break;
            }
            let (k, v) = line.split_once(':').ok_or(INVALID)?;
            if k.eq_ignore_ascii_case("Host") {
                if host.replace(v.trim()).is_some() {
                    return Err(INVALID);
                }
            } else if !k.eq_ignore_ascii_case("Connection")
                && !k.eq_ignore_ascii_case("Accept")
                && !k.eq_ignore_ascii_case("User-Agent")
            {
                return Err(INVALID);
            }
        }
        if lines.next().is_some() {
            return Err(INVALID);
        }
        let host = host.ok_or(INVALID)?;
        let socket = host.parse::<std::net::SocketAddr>().map_err(|_| INVALID)?;
        if !socket.ip().is_loopback() || socket.port() == 0 || socket.port() == 80 {
            return Err(INVALID);
        }
        let origin = format!("http://{host}");
        if info
            .and_then(|i| i.target_origin.as_deref())
            .is_some_and(|t| t.trim_end_matches('/') != origin)
        {
            return Err(INVALID);
        }
        let mut call = Self::check(&format!("{origin}{path}"))?;
        call.method = method;
        Ok(call)
    }

    pub fn chat(config: &Profile, turns: &[Turn<'_>]) -> Result<Self> {
        config.validate(turns)?;
        let owned: Vec<ChatTurn> = turns
            .iter()
            .map(|t| match t.role {
                "system" => ChatTurn::System(t.content.to_owned()),
                "assistant" => ChatTurn::Assistant {
                    text: t.content.to_owned(),
                    tool_calls: Vec::new(),
                },
                _ => ChatTurn::User(t.content.to_owned()),
            })
            .collect();
        Self::build_chat(config, &owned, &[])
    }

    pub fn chat_with_tools(
        config: &Profile,
        turns: &[ChatTurn],
        tools: &[ToolSpec],
    ) -> Result<Self> {
        config.validate_chat_turns(turns)?;
        Self::build_chat(config, turns, tools)
    }

    fn build_chat(config: &Profile, turns: &[ChatTurn], tools: &[ToolSpec]) -> Result<Self> {
        if config.provider.cli().is_some() {
            return Err("Choose the local login option.");
        }
        let url = endpoint(&config.url)?;
        let key = config.key.clone();
        if !key.is_empty() && url.scheme() != "https" {
            return Err("Credentials require HTTPS.");
        }
        if key.len() > 4096 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("Invalid credential.");
        }
        let output = config
            .output
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=MAX_OUTPUT_TOKENS).contains(n))
            .ok_or("Set maximum output to 1-1048576 tokens.")?;
        let format = config.format;
        let mut body = json!({"model":config.model,"stream":config.stream});
        match format {
            Format::Responses => {
                body["input"] = Value::Array(encode_responses_turns(turns));
                body["store"] = json!(false);
                body["max_output_tokens"] = json!(output);
                if let Some(effort) = config
                    .reasoning_effort
                    .and_then(super::orchestrator::ReasoningEffort::as_api_str)
                {
                    body["reasoning"] = json!({"effort": effort});
                }
                if !tools.is_empty() {
                    body["tools"] = Value::Array(format_tools_for(Format::Responses, tools));
                    body["tool_choice"] = json!("auto");
                }
            }
            Format::Messages => {
                let (system_text, messages) = encode_messages_turns(turns);
                if !system_text.is_empty() {
                    body["system"] = json!(system_text);
                }
                body["messages"] = Value::Array(messages);
                body["max_tokens"] = json!(output);
                if !tools.is_empty() {
                    body["tools"] = Value::Array(format_tools_for(Format::Messages, tools));
                }
            }
            Format::Chat => {
                body["messages"] = Value::Array(encode_chat_turns(turns));
                body[if url.host_str() == Some("api.openai.com") {
                    "max_completion_tokens"
                } else {
                    "max_tokens"
                }] = json!(output);
                if let Some(effort) = config
                    .reasoning_effort
                    .and_then(super::orchestrator::ReasoningEffort::as_api_str)
                {
                    body["reasoning_effort"] = json!(effort);
                }
                if !tools.is_empty() {
                    body["tools"] = Value::Array(format_tools_for(Format::Chat, tools));
                    body["tool_choice"] = json!("auto");
                }
            }
        }
        if !config.temperature.is_empty() {
            let t = config
                .temperature
                .parse::<f64>()
                .ok()
                .filter(|t| (0.0..=2.0).contains(t))
                .ok_or("Use a temperature from 0 to 2 or leave it blank.")?;
            body["temperature"] = json!(t);
        }
        Ok(Self {
            url,
            method: "POST",
            body: body.to_string(),
            format: Some(format),
            key,
            route: ApiRoute::default(),
        })
    }

    /// Freeze only the rule and address needed for this send. Local checks
    /// and literal loopback providers never leave the machine via a proxy.
    pub fn with_project_network(mut self, project: &Project) -> Self {
        if self.format.is_none() || self.url.scheme() != "https" {
            return self;
        }
        let Some(host) = self.url.host_str().map(|h| h.trim_matches(['[', ']'])) else {
            return self;
        };
        if host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        {
            return self;
        }
        let service = HttpService::new(host, self.url.port_or_known_default().unwrap_or(443), true);
        let dns: &ProjectDns = &project.dns;
        let mut proxy = select_first(&project.upstream_proxies, &service).cloned();
        if let Some(p) = &mut proxy
            && let Some(ip) = dns.address(p.host.trim())
        {
            p.host = ip.to_string();
        }
        self.route = ApiRoute {
            proxy,
            address: dns.address(host),
            preference: dns.mode.clone(),
        };
        self
    }

    pub fn body(&self) -> &str {
        &self.body
    }
    pub fn has_key(&self) -> bool {
        !self.key.is_empty()
    }

    pub async fn send(self) -> Result<Reply> {
        self.run(|_| {}).await
    }
    pub async fn run(self, delta: impl FnMut(StreamDelta)) -> Result<Reply> {
        self.run_metered(&mut Usage::default(), delta).await
    }

    fn pacing_key(&self) -> String {
        let host = self
            .url
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        let port = self.url.port_or_known_default().unwrap_or(0);
        format!("{host}:{port}")
    }

    pub async fn run_metered(
        self,
        meter: &mut Usage,
        mut delta: impl FnMut(StreamDelta),
    ) -> Result<Reply> {
        pace_request(&self.pacing_key(), REQUEST_PACING).await;
        self.connect(&mut delta, meter).await
    }

    /// Like [`Call::run_metered`], but retries the same request with backoff
    /// when the provider answers 429 or transient 5xx before streaming starts.
    /// `delays` lists the wait seconds before each retry attempt.
    pub async fn run_metered_retrying(
        self,
        meter: &mut Usage,
        mut delta: impl FnMut(StreamDelta),
        delays: &[u64],
        mut on_retry: impl FnMut(usize, u64),
    ) -> Result<Reply> {
        for attempt in 0..=delays.len() {
            let mut emitted_delta = false;
            let outcome = self
                .clone()
                .run_metered(meter, |ev| {
                    emitted_delta = true;
                    delta(ev);
                })
                .await;
            match outcome {
                Err(e)
                    if (e == RATE_LIMITED || e == TRANSIENT_ERROR)
                        && !emitted_delta
                        && attempt < delays.len() =>
                {
                    let wait = delays[attempt];
                    on_retry(attempt + 1, wait);
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                }
                other => return other,
            }
        }
        unreachable!("loop returns on the last attempt")
    }

    async fn connect(
        self,
        delta: &mut impl FnMut(StreamDelta),
        meter: &mut Usage,
    ) -> Result<Reply> {
        let host = self
            .url
            .host_str()
            .ok_or("Missing host.")?
            .trim_matches(['[', ']']);
        let port = self.url.port_or_known_default().ok_or("Missing port.")?;
        let tcp = tokio::time::timeout(CONNECT_HEADERS_TIMEOUT, self.route.connect(host, port))
            .await
            .map_err(|_| "Request timed out.")??;
        if self.url.scheme() == "http" {
            return self.exchange(tcp, delta, meter).await;
        }
        let name = ServerName::try_from(host.to_owned()).map_err(|_| "Invalid TLS host.")?;
        let config = shared_tls_config()?;
        let tls = tokio::time::timeout(
            CONNECT_HEADERS_TIMEOUT,
            TlsConnector::from(config).connect(name, tcp),
        )
        .await
        .map_err(|_| "Request timed out.")?
        .map_err(|_| "TLS verification failed.")?;
        self.exchange(tls, delta, meter).await
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        io: S,
        delta: &mut impl FnMut(StreamDelta),
        meter: &mut Usage,
    ) -> Result<Reply> {
        let mut builder = Request::builder()
            .method(self.method)
            .uri(&self.url[url::Position::BeforePath..url::Position::AfterQuery])
            .header(
                "Host",
                &self.url[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .header("Connection", "close");
        if let Some(format) = self.format {
            builder = builder.header("Content-Type", "application/json");
            if format == Format::Messages {
                builder = builder.header("anthropic-version", "2023-06-01");
            }
            if !self.key.is_empty() {
                let (header, mut value) = match format {
                    Format::Chat | Format::Responses => {
                        ("Authorization", format!("Bearer {}", self.key.as_str()))
                    }
                    Format::Messages => ("x-api-key", self.key.to_string()),
                };
                let mut secret = hyper::header::HeaderValue::from_str(&value)
                    .map_err(|_| "Invalid credential.")?;
                zeroize::Zeroize::zeroize(&mut value);
                secret.set_sensitive(true);
                builder = builder.header(header, secret);
            }
        }
        let request = builder
            .body(Full::new(Bytes::from(self.body)))
            .map_err(|_| "Invalid request.")?;
        let (mut writer, connection) = http1::Builder::new()
            .max_buf_size(32768)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|_| "HTTP handshake failed.")?;
        // Drive the connection in this future so cancellation cannot leave a detached sender.
        let exchange = async {
            let response = tokio::time::timeout(CONNECT_HEADERS_TIMEOUT, writer.send_request(request))
                .await
                .map_err(|_| "Request timed out.")?
                .map_err(|_| "HTTP request failed.")?;
            let status = response.status();
            if status.is_redirection() {
                return Err("Redirect refused.");
            }
            let Some(format) = self.format else {
                return Ok(Reply::Status(status.as_u16()));
            };
            if status.as_u16() == 429 {
                return Err(RATE_LIMITED);
            }
            if !status.is_success() {
                return Err(match status.as_u16() {
                    400 | 422 => {
                        "Provider rejected the request payload (HTTP 400). Check model, protocol, or tool compatibility."
                    }
                    401 | 403 => "Provider denied access. Check your account or API key.",
                    404 | 405 if self.method == "GET" => "Model discovery unavailable.",
                    502 | 503 | 504 | 529 => TRANSIENT_ERROR,
                    _ => "Provider declined the request.",
                });
            }
            // Only catalog requests have both a provider format and a GET method.
            if self.method == "GET" {
                let bytes = tokio::time::timeout(
                    BODY_READ_TIMEOUT,
                    Limited::new(response.into_body(), 4 * 1024 * 1024).collect(),
                )
                .await
                .map_err(|_| "Request timed out.")?
                .map_err(|_| "Invalid or oversized model list.")?
                .to_bytes();
                return String::from_utf8(bytes.to_vec())
                    .map(Reply::Text)
                    .map_err(|_| "Invalid model list.");
            }
            if response
                .headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                .is_some_and(|s| {
                    let media = s.split_once(';').map_or(s, |(mime, _)| mime);
                    media.trim().eq_ignore_ascii_case("text/event-stream")
                })
            {
                let mut body = Limited::new(response.into_body(), 32 * 1024 * 1024);
                let mut parser = Events::default();
                while let Some(frame) = tokio::time::timeout(STREAM_IDLE_TIMEOUT, body.frame())
                    .await
                    .map_err(|_| "Request timed out.")?
                {
                    let frame = frame.map_err(|_| "Interrupted or oversized stream.")?;
                    if let Some(bytes) = frame.data_ref() {
                        parser.push(bytes, format, &self.key, delta)?;
                        if parser.done {
                            break;
                        }
                    }
                }
                // Some Chat Completions servers close cleanly after the stop event.
                // Still process trailing events and reject transport errors before EOF.
                if !parser.done && !parser.line.is_empty() {
                    parser.push(b"\n", format, &self.key, delta)?;
                }
                if !(parser.done || parser.stopped) {
                    return Err("Provider stream did not complete.");
                }
                *meter = parser.meter;
                return parser.into_reply(&self.key);
            }
            let bytes = tokio::time::timeout(
                BODY_READ_TIMEOUT,
                Limited::new(response.into_body(), 8 * 1024 * 1024).collect(),
            )
            .await
            .map_err(|_| "Request timed out.")?
            .map_err(|_| "Invalid or oversized reply.")?
            .to_bytes();
            let doc: Value =
                serde_json::from_slice(&bytes).map_err(|_| "Invalid provider JSON.")?;
            meter.observe(&doc);
            let reply = format.extract(&doc)?;
            if !self.key.is_empty() && reply_contains_secret(&reply, self.key.as_str()) {
                return Err("Provider echoed a credential.");
            }
            Ok(reply)
        };
        tokio::pin!(exchange);
        tokio::select! {
            result=&mut exchange=>result,
            _=connection=>exchange.await,
        }
    }
}

fn shared_tls_config() -> Result<Arc<ClientConfig>> {
    static CONFIG: OnceLock<std::result::Result<Arc<ClientConfig>, &'static str>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| "TLS unavailable.")?
                .with_platform_verifier()
                .map_err(|_| "Platform certificate verifier unavailable.")?
                .with_no_client_auth();
            Ok(Arc::new(cfg))
        })
        .clone()
}

fn value_contains_secret(val: &Value, key: &str) -> bool {
    match val {
        Value::String(s) => s.contains(key),
        Value::Array(arr) => arr.iter().any(|v| value_contains_secret(v, key)),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains(key) || value_contains_secret(v, key)),
        _ => false,
    }
}

fn reply_contains_secret(reply: &Reply, key: &str) -> bool {
    if key.is_empty() {
        return false;
    }
    match reply {
        Reply::Text(text) => text.contains(key),
        Reply::ToolCalls { text, calls } => {
            text.contains(key)
                || calls.iter().any(|c| {
                    c.id.contains(key)
                        || c.name.contains(key)
                        || value_contains_secret(&c.arguments, key)
                })
        }
        Reply::Status(_) => false,
    }
}

fn parse_tool_arguments(raw: &Value) -> Value {
    match raw {
        Value::Object(_) => raw.clone(),
        Value::Null => Value::Object(Default::default()),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                Value::Object(Default::default())
            } else {
                serde_json::from_str::<Value>(trimmed)
                    .map(|parsed| ensure_object_arguments(&parsed))
                    .unwrap_or_else(|_| json!({"raw": text}))
            }
        }
        other => json!({"value": other}),
    }
}

fn ensure_object_arguments(val: &Value) -> Value {
    match val {
        Value::Object(_) => val.clone(),
        Value::Null => Value::Object(Default::default()),
        other => json!({"value": other}),
    }
}

fn fallback_call_id(id: &str, idx: usize) -> String {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        format!("call_{}", idx + 1)
    } else {
        trimmed.to_owned()
    }
}

fn encode_chat_turns(turns: &[ChatTurn]) -> Vec<Value> {
    let mut out = Vec::with_capacity(turns.len());
    for turn in turns {
        match turn {
            ChatTurn::System(text) => {
                out.push(json!({"role": "system", "content": text}));
            }
            ChatTurn::User(text) => {
                out.push(json!({"role": "user", "content": text}));
            }
            ChatTurn::Assistant { text, tool_calls } if tool_calls.is_empty() => {
                out.push(json!({"role": "assistant", "content": text}));
            }
            ChatTurn::Assistant { text, tool_calls } => {
                let tc: Vec<Value> = tool_calls
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| {
                        let args_obj = ensure_object_arguments(&c.arguments);
                        json!({
                            "id": fallback_call_id(&c.id, idx),
                            "type": "function",
                            "function": {
                                "name": c.name,
                                "arguments": args_obj.to_string(),
                            }
                        })
                    })
                    .collect();
                let content = if text.is_empty() {
                    Value::Null
                } else {
                    Value::String(text.clone())
                };
                out.push(json!({
                    "role": "assistant",
                    "content": content,
                    "tool_calls": tc,
                }));
            }
            ChatTurn::Tool {
                call_id, content, ..
            } => {
                out.push(json!({
                    "role": "tool",
                    "tool_call_id": fallback_call_id(call_id, 0),
                    "content": content,
                }));
            }
        }
    }
    out
}

fn encode_messages_turns(turns: &[ChatTurn]) -> (String, Vec<Value>) {
    let mut system_parts = Vec::new();
    let mut messages: Vec<Value> = Vec::with_capacity(turns.len());
    let mut pending_tool_blocks: Vec<Value> = Vec::new();
    let flush_tools = |blocks: &mut Vec<Value>, msgs: &mut Vec<Value>| {
        if !blocks.is_empty() {
            msgs.push(json!({"role": "user", "content": std::mem::take(blocks)}));
        }
    };
    for turn in turns {
        match turn {
            ChatTurn::System(text) => {
                flush_tools(&mut pending_tool_blocks, &mut messages);
                system_parts.push(text.as_str());
            }
            ChatTurn::User(text) => {
                flush_tools(&mut pending_tool_blocks, &mut messages);
                messages.push(json!({"role": "user", "content": text}));
            }
            ChatTurn::Assistant { text, tool_calls } => {
                flush_tools(&mut pending_tool_blocks, &mut messages);
                if tool_calls.is_empty() {
                    messages.push(json!({"role": "assistant", "content": text}));
                    continue;
                }
                let mut blocks = Vec::with_capacity(tool_calls.len() + 1);
                if !text.is_empty() {
                    blocks.push(json!({"type": "text", "text": text}));
                }
                for (idx, c) in tool_calls.iter().enumerate() {
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": fallback_call_id(&c.id, idx),
                        "name": c.name,
                        "input": ensure_object_arguments(&c.arguments),
                    }));
                }
                messages.push(json!({"role": "assistant", "content": blocks}));
            }
            ChatTurn::Tool {
                call_id, content, ..
            } => {
                pending_tool_blocks.push(json!({
                    "type": "tool_result",
                    "tool_use_id": fallback_call_id(call_id, 0),
                    "content": content,
                }));
            }
        }
    }
    flush_tools(&mut pending_tool_blocks, &mut messages);
    (system_parts.join("\n\n"), messages)
}

fn encode_responses_turns(turns: &[ChatTurn]) -> Vec<Value> {
    let mut out = Vec::with_capacity(turns.len());
    for turn in turns {
        match turn {
            ChatTurn::System(text) => {
                out.push(json!({"role": "system", "content": text}));
            }
            ChatTurn::User(text) => {
                out.push(json!({"role": "user", "content": text}));
            }
            ChatTurn::Assistant { text, tool_calls } => {
                if !text.is_empty() {
                    out.push(json!({
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": text}],
                    }));
                }
                for (idx, c) in tool_calls.iter().enumerate() {
                    let args_obj = ensure_object_arguments(&c.arguments);
                    out.push(json!({
                        "type": "function_call",
                        "call_id": fallback_call_id(&c.id, idx),
                        "name": c.name,
                        "arguments": args_obj.to_string(),
                    }));
                }
            }
            ChatTurn::Tool {
                call_id, content, ..
            } => {
                out.push(json!({
                    "type": "function_call_output",
                    "call_id": fallback_call_id(call_id, 0),
                    "output": content,
                }));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{
        Provider,
        context::{Scope, Snapshot},
    };
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[test]
    fn deny_nonlocal_cleartext_ambiguous_targets_and_credentials() {
        for raw in [
            "file:///a",
            "http://external.invalid",
            "http://127.1:1337/",
            "https://user:pass@example.invalid",
            "https://host.invalid/?query",
            "https://host.invalid/#x",
            "https://host.invalid/a/../x",
            "https://host.invalid/%2e",
        ] {
            assert!(Call::check(raw).is_err(), "{raw}");
        }
        let mut p = Provider::Custom.profile();
        p.url = "http://127.0.0.1:9999".into();
        p.model = "model".into();
        p.key = Zeroizing::new("secret".into());
        assert!(
            Call::chat(
                &p,
                &[Turn {
                    role: "user",
                    content: "test"
                }]
            )
            .is_err()
        );
        let mut project = Project::default();
        for draft in [
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: outside.invalid:9000\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nCookie: private\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\nbody",
            "GET /?secret HTTP/1.1\r\nHost: 127.0.0.1:9000\r\n\r\n",
        ] {
            project.drafts = vec![draft.into()];
            assert!(Call::repeater(&project, 0).is_err());
        }
    }

    #[tokio::test]
    async fn provider_returns_text_only_and_redirects_are_not_followed() {
        let snap =
            Snapshot::capture(&Project::default(), &[Scope::Project], Default::default()).unwrap();
        for (format, reply) in [
            (
                Format::Messages,
                r#"{"content":[{"type":"thinking","text":"hidden"},{"type":"text","text":"reviewed"}]}"#,
            ),
            (
                Format::Responses,
                r#"{"status":"completed","output":[{"type":"reasoning"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"review"},{"type":"output_text","text":"ed"}]}]}"#,
            ),
            (
                Format::Chat,
                r#"{"choices":[{"message":{"content":"reviewed"}}]}"#,
            ),
            (Format::Chat, "redirect"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/review", listener.local_addr().unwrap());
            let mut p = Provider::Custom.profile();
            p.url = url;
            p.format = format;
            p.model = "test-model".into();
            p.stream = false;
            let call = Call::chat(
                &p,
                &[Turn {
                    role: "user",
                    content: snap.json(),
                }],
            )
            .unwrap();
            let server = async {
                let (mut client, _) = listener.accept().await.unwrap();
                let mut buf = vec![0; 8192];
                let mut used = 0;
                loop {
                    let n = client.read(&mut buf[used..]).await.unwrap();
                    assert_ne!(n, 0);
                    used += n;
                    let request = String::from_utf8_lossy(&buf[..used]);
                    if let Some((headers, body)) = request.split_once("\r\n\r\n")
                        && let Ok(doc) = serde_json::from_str::<Value>(body)
                    {
                        assert!(headers.starts_with("POST /review HTTP/1.1"));
                        assert_eq!(doc["model"], "test-model");
                        assert_eq!(
                            headers.contains("anthropic-version:"),
                            format == Format::Messages
                        );
                        let input = if format == Format::Responses {
                            assert_eq!(doc["store"], false);
                            assert!(doc.get("messages").is_none());
                            &doc["input"][0]["content"]
                        } else {
                            &doc["messages"][0]["content"]
                        };
                        assert!(input.as_str().unwrap().contains(snap.json()));
                        assert!(doc.get("tools").is_none());
                        break;
                    }
                }
                let status = if reply == "redirect" {
                    "302 Found\r\nLocation: /other"
                } else {
                    "200 OK"
                };
                client
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{reply}",
                            reply.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            };
            let (result, ()) = tokio::join!(call.send(), server);
            if reply == "redirect" {
                assert_eq!(result, Err("Redirect refused."));
            } else {
                assert_eq!(result.unwrap(), Reply::Text("reviewed".into()));
            }
        }
    }

    #[test]
    fn chat_extract_rejects_invalid_content_and_detects_nested_secret() {
        let invalid = serde_json::json!({
            "choices": [{
                "message": {
                    "content": ["not", "a", "string"],
                    "tool_calls": [{
                        "id": "call_1",
                        "function": {"name": "get_scope", "arguments": "{}"}
                    }]
                }
            }]
        });
        assert!(Format::Chat.extract(&invalid).is_err());

        let reply = Reply::ToolCalls {
            text: String::new(),
            calls: vec![ToolCallRequest {
                id: "c1".into(),
                name: "test".into(),
                arguments: serde_json::json!({"nested": [{"k": "my-secret-value"}]}),
            }],
        };
        assert!(reply_contains_secret(&reply, "my-secret-value"));
        assert!(!reply_contains_secret(&reply, "other-secret"));
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Messages => "Anthropic Messages",
            Self::Chat => "Chat Completions",
            Self::Responses => "OpenAI Responses",
        })
    }
}

#[derive(Default)]
struct StreamToolCall {
    id: String,
    name: String,
    args: String,
}

#[derive(Default)]
struct Events {
    meter: Usage,
    line: Vec<u8>,
    text: String,
    sent: usize,
    done: bool,
    stopped: bool,
    calls: Vec<StreamToolCall>,
}
fn parse_event_index(value: &Value, default_idx: usize) -> Result<usize> {
    match value.as_u64() {
        Some(raw) => usize::try_from(raw).map_err(|_| "Too many tool calls."),
        None => Ok(default_idx),
    }
}

impl Events {
    fn into_reply(self, key: &str) -> Result<Reply> {
        let parsed_calls: Vec<ToolCallRequest> = self
            .calls
            .into_iter()
            .filter(|c| !c.name.is_empty())
            .enumerate()
            .map(|(idx, c)| {
                let arguments = if c.args.trim().is_empty() {
                    Value::Object(Default::default())
                } else {
                    serde_json::from_str::<Value>(&c.args)
                        .map(|v| ensure_object_arguments(&v))
                        .unwrap_or_else(|_| json!({"raw": c.args}))
                };
                ToolCallRequest {
                    id: fallback_call_id(&c.id, idx),
                    name: c.name,
                    arguments,
                }
            })
            .collect();
        let reply = if !parsed_calls.is_empty() {
            Reply::ToolCalls {
                text: self.text,
                calls: parsed_calls,
            }
        } else {
            if self.text.trim().is_empty() {
                return Err("Provider stream did not complete.");
            }
            Reply::Text(self.text)
        };
        if !key.is_empty() && reply_contains_secret(&reply, key) {
            return Err("Provider echoed a credential.");
        }
        Ok(reply)
    }

    fn slot_mut(&mut self, idx: usize) -> Result<&mut StreamToolCall> {
        if idx > 64 {
            return Err("Too many tool calls.");
        }
        if self.calls.len() <= idx {
            self.calls.resize_with(idx + 1, StreamToolCall::default);
        }
        Ok(&mut self.calls[idx])
    }

    // Decode after framing. A transport frame may split a UTF-8 code point.
    fn push(
        &mut self,
        bytes: &[u8],
        format: Format,
        key: &str,
        emit: &mut impl FnMut(StreamDelta),
    ) -> Result<()> {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            self.line.extend_from_slice(part);
            if self.line.len() > 524288 {
                return Err("Oversized provider event.");
            }
            if !part.ends_with(b"\n") {
                continue;
            }
            let line = std::str::from_utf8(&self.line).map_err(|_| "Invalid stream encoding.")?;
            if let Some(data) = line
                .strip_prefix("data:")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if format == Format::Chat && data == "[DONE]" {
                    self.done = true;
                } else {
                    let doc: Value =
                        serde_json::from_str(data).map_err(|_| "Invalid provider event.")?;
                    self.meter.observe(&doc);
                    let kind = doc["type"].as_str().unwrap_or_default();
                    if !doc["error"].is_null()
                        || matches!(kind, "error" | "response.failed" | "response.incomplete")
                    {
                        return Err("Provider interrupted the reply.");
                    }
                    let mut text = None;
                    match format {
                        Format::Chat => {
                            let choice = &doc["choices"][0];
                            if !choice.is_null() {
                                if matches!(
                                    choice["finish_reason"].as_str(),
                                    Some(
                                        "stop"
                                            | "tool_calls"
                                            | "function_call"
                                            | "length"
                                            | "end_turn"
                                    )
                                ) {
                                    self.stopped = true;
                                }
                                if let Some(arr) = choice["delta"]["tool_calls"].as_array() {
                                    for (pos, tc) in arr.iter().enumerate() {
                                        let idx = parse_event_index(&tc["index"], pos)?;
                                        let slot = self.slot_mut(idx)?;
                                        if let Some(id) =
                                            tc["id"].as_str().filter(|s| !s.is_empty())
                                            && slot.id.is_empty()
                                        {
                                            slot.id = id.to_owned();
                                        }
                                        if let Some(name) = tc["function"]["name"]
                                            .as_str()
                                            .filter(|s| !s.is_empty())
                                            && slot.name != name
                                        {
                                            if slot.name.is_empty() || name.starts_with(&slot.name)
                                            {
                                                slot.name = name.to_owned();
                                            } else {
                                                slot.name.push_str(name);
                                            }
                                        }
                                        match &tc["function"]["arguments"] {
                                            Value::String(args) => slot.args.push_str(args),
                                            Value::Object(_) => {
                                                slot.args = tc["function"]["arguments"].to_string();
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            if let Some(reasoning) = choice["delta"]["reasoning_content"]
                                .as_str()
                                .or_else(|| choice["delta"]["reasoning"].as_str())
                                .filter(|s| !s.is_empty())
                            {
                                emit(StreamDelta::Thinking(reasoning.to_owned()));
                            }
                            text = choice["delta"]["content"].as_str();
                        }
                        Format::Messages => match kind {
                            "content_block_start" if doc["content_block"]["type"] == "tool_use" => {
                                let idx = parse_event_index(&doc["index"], self.calls.len())?;
                                let id = doc["content_block"]["id"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_owned();
                                let name = doc["content_block"]["name"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_owned();
                                let slot = self.slot_mut(idx)?;
                                slot.id = id;
                                slot.name = name;
                            }
                            "content_block_delta" => {
                                let dt = doc["delta"]["type"].as_str().unwrap_or_default();
                                if dt == "input_json_delta" {
                                    let idx = parse_event_index(
                                        &doc["index"],
                                        self.calls.len().saturating_sub(1),
                                    )?;
                                    if let Some(chunk) = doc["delta"]["partial_json"].as_str() {
                                        self.slot_mut(idx)?.args.push_str(chunk);
                                    }
                                } else if dt == "thinking_delta" {
                                    if let Some(chunk) = doc["delta"]["thinking"].as_str() {
                                        emit(StreamDelta::Thinking(chunk.to_owned()));
                                    }
                                } else {
                                    text = doc["delta"]["text"].as_str();
                                }
                            }
                            "message_delta" => {
                                if matches!(
                                    doc["delta"]["stop_reason"].as_str(),
                                    Some("end_turn" | "tool_use" | "max_tokens")
                                ) {
                                    self.stopped = true;
                                }
                            }
                            _ => {}
                        },
                        Format::Responses => match kind {
                            "response.output_text.delta" => {
                                text = doc["delta"].as_str();
                            }
                            "response.reasoning_summary_text.delta"
                            | "response.reasoning_text.delta" => {
                                if let Some(chunk) = doc["delta"].as_str() {
                                    emit(StreamDelta::Thinking(chunk.to_owned()));
                                }
                            }
                            "response.output_item.added"
                                if doc["item"]["type"] == "function_call" =>
                            {
                                let idx =
                                    parse_event_index(&doc["output_index"], self.calls.len())?;
                                let id = doc["item"]["call_id"]
                                    .as_str()
                                    .or_else(|| doc["item"]["id"].as_str())
                                    .unwrap_or_default()
                                    .to_owned();
                                let name =
                                    doc["item"]["name"].as_str().unwrap_or_default().to_owned();
                                let slot = self.slot_mut(idx)?;
                                slot.id = id;
                                slot.name = name;
                            }
                            "response.function_call_arguments.delta" => {
                                let idx = parse_event_index(
                                    &doc["output_index"],
                                    self.calls.len().saturating_sub(1),
                                )?;
                                if let Some(chunk) = doc["delta"].as_str() {
                                    self.slot_mut(idx)?.args.push_str(chunk);
                                }
                            }
                            "response.output_item.done"
                                if doc["item"]["type"] == "function_call" =>
                            {
                                let idx = parse_event_index(
                                    &doc["output_index"],
                                    self.calls.len().saturating_sub(1),
                                )?;
                                let slot = self.slot_mut(idx)?;
                                if slot.id.is_empty()
                                    && let Some(id) = doc["item"]["call_id"]
                                        .as_str()
                                        .or_else(|| doc["item"]["id"].as_str())
                                {
                                    slot.id = id.to_owned();
                                }
                                if slot.name.is_empty()
                                    && let Some(name) = doc["item"]["name"].as_str()
                                {
                                    slot.name = name.to_owned();
                                }
                                if slot.args.is_empty()
                                    && let Some(args) = doc["item"]["arguments"].as_str()
                                {
                                    slot.args = args.to_owned();
                                }
                            }
                            "response.completed"
                                if !self.calls.iter().any(|c| !c.name.is_empty()) =>
                            {
                                if let Some(arr) = doc["response"]["output"].as_array() {
                                    for item in arr {
                                        if item["type"] == "function_call" {
                                            self.calls.push(StreamToolCall {
                                                id: item["call_id"]
                                                    .as_str()
                                                    .or_else(|| item["id"].as_str())
                                                    .unwrap_or_default()
                                                    .to_owned(),
                                                name: item["name"]
                                                    .as_str()
                                                    .unwrap_or_default()
                                                    .to_owned(),
                                                args: item["arguments"]
                                                    .as_str()
                                                    .unwrap_or("{}")
                                                    .to_owned(),
                                            });
                                        }
                                    }
                                }
                            }
                            _ => {}
                        },
                    }
                    if let Some(t) = text {
                        if self.text.len().saturating_add(t.len()) > 262144 {
                            return Err("Reply exceeds 256 KiB.");
                        }
                        self.text.push_str(t);
                    }
                    self.done = matches!(
                        (format, kind),
                        (Format::Messages, "message_stop")
                            | (Format::Responses, "response.completed")
                    );
                }
            }
            self.line.clear();
            if self.done {
                break;
            }
        }
        let pending = &self.text[self.sent..];
        if !key.is_empty() && pending.contains(key) {
            return Err("Provider echoed a credential.");
        }
        // Never display a credential split over multiple events.
        let mut end = self.text.len();
        if !self.done && !key.is_empty() {
            let pending_bytes = pending.as_bytes();
            let key_bytes = key.as_bytes();
            let max = pending_bytes.len().min(key_bytes.len().saturating_sub(1));
            let withheld = (1..=max)
                .rev()
                .find(|n| pending_bytes.ends_with(&key_bytes[..*n]))
                .unwrap_or(0);
            let candidate_end = end.saturating_sub(withheld);
            if self.text.is_char_boundary(candidate_end) {
                end = candidate_end;
            }
        }
        if end > self.sent {
            emit(StreamDelta::Text(self.text[self.sent..end].to_owned()));
            self.sent = end;
        }
        Ok(())
    }
}

#[test]
fn streaming_events_capture_thinking_deltas_separate_from_text() {
    for (format, event) in [
        (
            Format::Chat,
            r#"{"choices":[{"delta":{"reasoning_content":"ponder"}}]}"#,
        ),
        (
            Format::Chat,
            r#"{"choices":[{"delta":{"reasoning":"deeply"}}]}"#,
        ),
        (
            Format::Messages,
            r#"{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"slowly"}}"#,
        ),
        (
            Format::Responses,
            r#"{"type":"response.reasoning_summary_text.delta","delta":"summarize"}"#,
        ),
        (
            Format::Responses,
            r#"{"type":"response.reasoning_text.delta","delta":"raw"}"#,
        ),
    ] {
        let mut parser = Events::default();
        let mut text = String::new();
        let mut thinking = String::new();
        for byte in format!("data: {event}\r\n\r\n").bytes() {
            parser
                .push(&[byte], format, "", &mut |delta| match delta {
                    StreamDelta::Text(s) => text.push_str(&s),
                    StreamDelta::Thinking(s) => thinking.push_str(&s),
                })
                .unwrap();
        }
        assert!(!thinking.is_empty(), "missing thinking for {event}");
        assert!(text.is_empty(), "thinking leaked into text for {event}");
    }
    // Text deltas keep flowing through the Text variant unchanged.
    let mut parser = Events::default();
    let mut text = String::new();
    let mut thinking = String::new();
    for byte in format!(
        "data: {}\r\n\r\ndata: {}\n\n",
        r#"{"choices":[{"delta":{"content":"hi"}}]}"#,
        "[DONE]"
    )
    .bytes()
    {
        parser
            .push(&[byte], Format::Chat, "", &mut |delta| match delta {
                StreamDelta::Text(s) => text.push_str(&s),
                StreamDelta::Thinking(s) => thinking.push_str(&s),
            })
            .unwrap();
    }
    assert_eq!(text, "hi");
    assert!(thinking.is_empty());
    assert!(parser.done);
}

#[test]
fn streaming_protocols_handle_split_characters_and_credentials() {
    for (format, event, stop) in [
        (
            Format::Chat,
            r#"{"choices":[{"delta":{"content":"\u00e9"}}]}"#,
            "[DONE]",
        ),
        (
            Format::Messages,
            r#"{"type":"content_block_delta","delta":{"text":"\u00e9"}}"#,
            r#"{"type":"message_stop"}"#,
        ),
        (
            Format::Responses,
            r#"{"type":"response.output_text.delta","delta":"\u00e9"}"#,
            r#"{"type":"response.completed"}"#,
        ),
    ] {
        let mut parser = Events::default();
        let mut out = String::new();
        for byte in format!("data: {event}\r\n\r\ndata: {stop}\n\n")
            .replace("\\u00e9", "\u{e9}")
            .bytes()
        {
            parser
                .push(&[byte], format, "", &mut |delta| match delta {
                    StreamDelta::Text(s) | StreamDelta::Thinking(s) => out.push_str(&s),
                })
                .unwrap();
        }
        assert_eq!(out, "\u{e9}");
        assert!(parser.done);
    }
    let mut parser = Events::default();
    for part in ["ab", "cd"] {
        let data = json!({"choices":[{"delta":{"content":part}}]});
        assert_eq!(
            parser
                .push(
                    format!("data: {data}\n").as_bytes(),
                    Format::Chat,
                    "abcd",
                    &mut |_| panic!()
                )
                .is_err(),
            part == "cd"
        );
    }
}

#[cfg(test)]
#[tokio::test]
async fn rate_limited_requests_retry_with_backoff_until_success() {
    use super::Provider;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let mut p = Provider::Custom.profile();
    p.url = url;
    p.format = Format::Chat;
    p.model = "test-model".into();
    p.stream = false;
    let turns = vec![Turn {
        role: "user",
        content: "ping",
    }];
    let call = Call::chat(&p, &turns).unwrap();
    let server = tokio::spawn(async move {
        for attempt in 0..3 {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 16384];
            let mut used = 0;
            loop {
                let n = client.read(&mut buf[used..]).await.unwrap();
                assert_ne!(n, 0);
                used += n;
                if String::from_utf8_lossy(&buf[..used]).contains("\r\n\r\n") {
                    break;
                }
            }
            let (head, body) = if attempt < 2 {
                (
                    String::from("HTTP/1.1 429 Too Many Requests\r\n"),
                    String::new(),
                )
            } else {
                (
                    String::from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"),
                    String::from(r#"{"choices":[{"message":{"content":"pong"}}]}"#),
                )
            };
            client
                .write_all(
                    format!("{head}Content-Length: {}\r\n\r\n{body}", body.len())
                        .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    let retries = Arc::new(Mutex::new(Vec::new()));
    let tracked = Arc::clone(&retries);
    let mut meter = Usage::default();
    let result = call
        .run_metered_retrying(&mut meter, |_| {}, &[0, 0], |attempt, wait| {
            tracked.lock().unwrap().push((attempt, wait))
        })
        .await;
    server.await.unwrap();
    assert_eq!(*retries.lock().unwrap(), vec![(1, 0), (2, 0)]);
    assert_eq!(result.unwrap(), Reply::Text("pong".into()));
}

#[cfg(test)]
#[tokio::test]
async fn requests_to_same_host_are_paced_by_at_least_250ms() {
    use super::Provider;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let mut p = Provider::Custom.profile();
    p.url = url;
    p.format = Format::Chat;
    p.model = "test-model".into();
    p.stream = false;
    let turns = vec![Turn {
        role: "user",
        content: "ping",
    }];
    let c1 = Call::chat(&p, &turns).unwrap();
    let c2 = Call::chat(&p, &turns).unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 16384];
            let mut used = 0;
            loop {
                let n = client.read(&mut buf[used..]).await.unwrap();
                assert_ne!(n, 0);
                used += n;
                if String::from_utf8_lossy(&buf[..used]).contains("\r\n\r\n") {
                    break;
                }
            }
            let body = r#"{"choices":[{"message":{"content":"pong"}}]}"#;
            client
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    let started = tokio::time::Instant::now();
    let (r1, r2) = tokio::join!(c1.send(), c2.send());
    let elapsed = started.elapsed();
    server.await.unwrap();
    assert_eq!(r1.unwrap(), Reply::Text("pong".into()));
    assert_eq!(r2.unwrap(), Reply::Text("pong".into()));
    assert!(
        elapsed >= Duration::from_millis(240),
        "expected >= 240ms pacing gap, got {elapsed:?}"
    );
}

#[cfg(test)]
#[tokio::test]
async fn chat_with_tools_roundtrips_tool_calls_and_blocks_secret_echo() {
    use super::Provider;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tools = super::tools::all_tool_specs();
    let turns = vec![
        ChatTurn::System("You inspect requests.".into()),
        ChatTurn::User("Inspect entry 0.".into()),
    ];
    for (format, body) in [
        (
            Format::Chat,
            r#"{"choices":[{"message":{"content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_http_request","arguments":"{\"index\":0}"}}]}}]}"#,
        ),
        (
            Format::Messages,
            r#"{"content":[{"type":"text","text":"Checking."},{"type":"tool_use","id":"toolu_1","name":"get_http_request","input":{"index":0}}]}"#,
        ),
        (
            Format::Responses,
            r#"{"status":"completed","output":[{"type":"function_call","call_id":"fc_1","name":"get_http_request","arguments":"{\"index\":0}"}]}"#,
        ),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let mut p = Provider::Custom.profile();
        p.url = url;
        p.format = format;
        p.model = "test-model".into();
        p.stream = false;
        let call = Call::chat_with_tools(&p, &turns, tools).unwrap();
        let server = async {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 65536];
            let mut used = 0;
            loop {
                let n = client.read(&mut buf[used..]).await.unwrap();
                assert_ne!(n, 0);
                used += n;
                let req = String::from_utf8_lossy(&buf[..used]);
                if let Some((_, req_body)) = req.split_once("\r\n\r\n")
                    && let Ok(doc) = serde_json::from_str::<Value>(req_body)
                {
                    assert!(!doc["tools"].as_array().unwrap().is_empty());
                    if format == Format::Messages {
                        assert_eq!(doc["system"], "You inspect requests.");
                    }
                    break;
                }
            }
            client
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(call.send(), server);
        match result.unwrap() {
            Reply::ToolCalls { calls, .. } => {
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].name, "get_http_request");
                assert_eq!(calls[0].arguments["index"], 0);
            }
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    let secret_reply = Reply::ToolCalls {
        text: String::new(),
        calls: vec![ToolCallRequest {
            id: "1".into(),
            name: "get_http_request".into(),
            arguments: json!({"note":"top-secret-key"}),
        }],
    };
    assert!(reply_contains_secret(&secret_reply, "top-secret-key"));
}

#[test]
fn streaming_events_accumulate_tool_calls_across_formats() {
    // OpenAI Chat streamed tool call chunks
    let mut chat_events = Events::default();
    for chunk in [
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"send_rep"}}]}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"tab\":1}"}}]}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"eater"}}]},"finish_reason":"tool_calls"}]}"#,
    ] {
        chat_events
            .push(
                format!("data: {chunk}\n").as_bytes(),
                Format::Chat,
                "",
                &mut |_| {},
            )
            .unwrap();
    }
    let Reply::ToolCalls { calls, .. } = chat_events.into_reply("").unwrap() else {
        panic!("expected tool calls");
    };
    assert_eq!(calls[0].name, "send_repeater");
    assert_eq!(calls[0].arguments["tab"], 1);

    // Anthropic Messages streamed tool_use
    let mut msg_events = Events::default();
    for chunk in [
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu1","name":"create_project"}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"name\":\"demo\"}"}}"#,
        r#"{"type":"message_stop"}"#,
    ] {
        msg_events
            .push(
                format!("data: {chunk}\n").as_bytes(),
                Format::Messages,
                "",
                &mut |_| {},
            )
            .unwrap();
    }
    let Reply::ToolCalls { calls, .. } = msg_events.into_reply("").unwrap() else {
        panic!("expected tool calls");
    };
    assert_eq!(calls[0].name, "create_project");
    assert_eq!(calls[0].arguments["name"], "demo");

    // OpenAI Responses streamed function_call
    let mut resp_events = Events::default();
    for chunk in [
        r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"fc1","name":"start_intruder"}}"#,
        r#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"tab\":2}"}"#,
        r#"{"type":"response.completed"}"#,
    ] {
        resp_events
            .push(
                format!("data: {chunk}\n").as_bytes(),
                Format::Responses,
                "",
                &mut |_| {},
            )
            .unwrap();
    }
    let Reply::ToolCalls { calls, .. } = resp_events.into_reply("").unwrap() else {
        panic!("expected tool calls");
    };
    assert_eq!(calls[0].name, "start_intruder");
    assert_eq!(calls[0].arguments["tab"], 2);
}

#[test]
fn responses_tools_disable_strict_and_sse_handles_repeated_ids_and_object_args() {
    use super::Provider;

    let mut p = Provider::OpenAI.profile();
    p.model = "gpt-5".into();
    p.key = Zeroizing::new("sk-test".into());
    let turns = vec![
        ChatTurn::System("Use Kibo tools.".into()),
        ChatTurn::User("List HTTP traffic".into()),
    ];
    let call = Call::chat_with_tools(&p, &turns, super::tools::all_tool_specs()).unwrap();
    let payload: Value = serde_json::from_str(call.body()).unwrap();
    assert_eq!(payload["tool_choice"], "auto");
    let tools = payload["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    assert!(
        tools.iter().all(|t| t["strict"] == false),
        "OpenAI Responses tools must explicitly set strict: false for optional properties"
    );

    // Repeated id & name across Chat SSE chunks must not be concatenated into duplicates.
    let mut chat_events = Events::default();
    for chunk in [
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_42","function":{"name":"get_scope","arguments":"{"}}]}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_42","function":{"name":"get_scope","arguments":"}"}}]},"finish_reason":"tool_calls"}]}"#,
    ] {
        chat_events
            .push(
                format!("data: {chunk}\n").as_bytes(),
                Format::Chat,
                "",
                &mut |_| {},
            )
            .unwrap();
    }
    let Reply::ToolCalls { calls, .. } = chat_events.into_reply("").unwrap() else {
        panic!("expected tool calls");
    };
    assert_eq!(calls[0].id, "call_42");
    assert_eq!(calls[0].name, "get_scope");
    assert!(calls[0].arguments.is_object());

    // Responses SSE with output_index > 0 and completed-event fallback still produces tool calls.
    let mut resp_events = Events::default();
    resp_events
        .push(
            format!(
                "data: {}\n",
                json!({
                    "type": "response.completed",
                    "response": {
                        "output": [
                            {"type": "reasoning"},
                            {"type": "function_call", "call_id": "", "name": "get_project_info", "arguments": "{}"}
                        ]
                    }
                })
            )
            .as_bytes(),
            Format::Responses,
            "",
            &mut |_| {},
        )
        .unwrap();
    let Reply::ToolCalls { calls, .. } = resp_events.into_reply("").unwrap() else {
        panic!("expected fallback function_call from response.completed");
    };
    assert_eq!(calls[0].name, "get_project_info");
    assert!(!calls[0].id.is_empty());

    // Anthropic Messages encoder always guarantees JSON object `input` and non-empty `id`.
    let (_, msgs) = encode_messages_turns(&[
        ChatTurn::User("check".into()),
        ChatTurn::Assistant {
            text: String::new(),
            tool_calls: vec![ToolCallRequest {
                id: String::new(),
                name: "get_scope".into(),
                arguments: Value::String("not-json".into()),
            }],
        },
    ]);
    let block = &msgs[1]["content"][0];
    assert_eq!(block["type"], "tool_use");
    assert!(!block["id"].as_str().unwrap().is_empty());
    assert!(block["input"].is_object());
}
